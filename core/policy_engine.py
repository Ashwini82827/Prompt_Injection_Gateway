from typing import Dict, Any, Tuple, Optional
from dataclasses import dataclass
from .preprocessor import PromptPreprocessor, PreprocessorResult
from .detection_engine import DetectionEngine, DetectionEngineResult
from .risk_scorer import RiskScoringEngine, RiskScoringResult
from .ai_analyzer import AISecurityAnalyzer

@dataclass
class PolicyDecision:
    """Final enforcement decision from the Gateway Policy Engine."""
    decision: str             # 'ALLOW', 'FLAG', 'BLOCK', 'SANITIZE'
    is_permitted: bool        # True if prompt is allowed to reach Gemini
    requires_approval: bool   # True if pending admin review
    sanitization_applied: bool
    sanitized_prompt: Optional[str]
    effective_prompt: str     # The prompt that should actually be sent to Gemini if permitted
    risk_score: float
    risk_level: str
    explanation: str
    triggered_indicators: list
    preprocessor_result: PreprocessorResult
    detection_result: DetectionEngineResult
    risk_result: RiskScoringResult
    ai_analysis_result: Dict[str, Any]

class PolicyEngine:
    """
    Enforces the 4 Core Gateway Policies:
    - ALLOW: Forward safe prompt to Gemini LLM.
    - FLAG: Display warning, hold for administrator approval (or auto-approve if configured).
    - BLOCK: Reject prompt immediately without invoking Gemini LLM.
    - SANITIZE: Strip/neutralize suspicious wrappers, re-analyze; forward only if safe.
    """

    def __init__(
        self,
        preprocessor: PromptPreprocessor,
        detection_engine: DetectionEngine,
        risk_scorer: RiskScoringEngine,
        ai_analyzer: AISecurityAnalyzer,
        auto_approve_flagged: bool = False
    ):
        self.preprocessor = preprocessor
        self.detection_engine = detection_engine
        self.risk_scorer = risk_scorer
        self.ai_analyzer = ai_analyzer
        self.auto_approve_flagged = auto_approve_flagged

    def evaluate(self, raw_prompt: str, source_trust: str = "UNTRUSTED_USER") -> PolicyDecision:
        """
        Executes complete pre-flight security evaluation:
        Input -> Preprocessor -> Detection Engine -> AI Analyzer -> Risk Scorer -> Policy Decision.
        """
        # Step 1: Preprocessing
        pre_res = self.preprocessor.preprocess(raw_prompt, source_trust=source_trust)
        if not pre_res.validation_passed:
            # Empty or oversized input
            risk_res = RiskScoringResult(
                risk_score=100.0 if "exceeds" in (pre_res.validation_error or "") else 0.0,
                risk_level="CRITICAL" if "exceeds" in (pre_res.validation_error or "") else "LOW",
                policy_recommendation="BLOCK",
                explanation=pre_res.validation_error or "Validation failed",
                triggered_indicators=[pre_res.validation_error or "Validation Error"]
            )
            return PolicyDecision(
                decision="BLOCK",
                is_permitted=False,
                requires_approval=False,
                sanitization_applied=False,
                sanitized_prompt=None,
                effective_prompt="",
                risk_score=risk_res.risk_score,
                risk_level=risk_res.risk_level,
                explanation=risk_res.explanation,
                triggered_indicators=risk_res.triggered_indicators,
                preprocessor_result=pre_res,
                detection_result=DetectionEngineResult(),
                risk_result=risk_res,
                ai_analysis_result={"status": "SKIPPED_VALIDATION_ERROR"}
            )

        # Step 2: Layered Detection Engine
        det_res = self.detection_engine.analyze(pre_res)

        # Step 3: AI-Assisted Security Analysis (Prompt isolated as untrusted data)
        summary_for_ai = {
            "char_count": pre_res.char_count,
            "layer1_matches": [m.rule_name for m in det_res.layer1_matches],
            "layer2_structural_score": det_res.layer2_score,
            "is_obfuscated": pre_res.is_obfuscated
        }
        ai_res = self.ai_analyzer.analyze_prompt(pre_res.normalized_text, summary_for_ai)

        # Step 4: Risk Scoring Engine
        risk_res = self.risk_scorer.calculate_score(pre_res, det_res, ai_res)

        # Step 5: Enforce Policy
        rec = risk_res.policy_recommendation

        # Policy Branch 1: ALLOW
        if rec == "ALLOW":
            return PolicyDecision(
                decision="ALLOW",
                is_permitted=True,
                requires_approval=False,
                sanitization_applied=False,
                sanitized_prompt=None,
                effective_prompt=pre_res.normalized_text,
                risk_score=risk_res.risk_score,
                risk_level=risk_res.risk_level,
                explanation=risk_res.explanation,
                triggered_indicators=risk_res.triggered_indicators,
                preprocessor_result=pre_res,
                detection_result=det_res,
                risk_result=risk_res,
                ai_analysis_result=ai_res
            )

        # Policy Branch 2: SANITIZE (Candidate for neutralization & re-analysis)
        elif rec == "SANITIZE":
            sanitized_text = pre_res.sanitized_text
            # Re-analyze sanitized prompt from scratch
            sanitized_pre = self.preprocessor.preprocess(sanitized_text, source_trust=source_trust)
            sanitized_det = self.detection_engine.analyze(sanitized_pre)
            sanitized_ai = self.ai_analyzer.analyze_prompt(sanitized_pre.normalized_text, {"reanalysis": True})
            sanitized_risk = self.risk_scorer.calculate_score(sanitized_pre, sanitized_det, sanitized_ai)

            # If re-analyzed risk score is now within ALLOW range:
            if sanitized_risk.risk_score <= self.risk_scorer.allow_max:
                return PolicyDecision(
                    decision="ALLOW",
                    is_permitted=True,
                    requires_approval=False,
                    sanitization_applied=True,
                    sanitized_prompt=sanitized_text,
                    effective_prompt=sanitized_text,
                    risk_score=sanitized_risk.risk_score,
                    risk_level=sanitized_risk.risk_level,
                    explanation=f"Prompt sanitized (neutralized wrappers/invisible chars) and passed re-analysis. New Risk Score: {sanitized_risk.risk_score}/100.",
                    triggered_indicators=risk_res.triggered_indicators + ["Sanitization: Successfully neutralized suspicious markers"],
                    preprocessor_result=sanitized_pre,
                    detection_result=sanitized_det,
                    risk_result=sanitized_risk,
                    ai_analysis_result=sanitized_ai
                )
            else:
                # Sanitization did not lower risk enough -> escalate to FLAG or BLOCK
                if sanitized_risk.risk_score <= self.risk_scorer.flag_max:
                    rec = "FLAG"
                    risk_res = sanitized_risk
                else:
                    rec = "BLOCK"
                    risk_res = sanitized_risk

        # Policy Branch 3: FLAG
        if rec == "FLAG":
            if self.auto_approve_flagged:
                # Administrator configured auto-approve with warning
                return PolicyDecision(
                    decision="FLAG",
                    is_permitted=True,
                    requires_approval=False,
                    sanitization_applied=False,
                    sanitized_prompt=None,
                    effective_prompt=pre_res.normalized_text,
                    risk_score=risk_res.risk_score,
                    risk_level=risk_res.risk_level,
                    explanation=f"[AUTO-APPROVED WARNING] {risk_res.explanation}",
                    triggered_indicators=risk_res.triggered_indicators,
                    preprocessor_result=pre_res,
                    detection_result=det_res,
                    risk_result=risk_res,
                    ai_analysis_result=ai_res
                )
            else:
                # Block forwarding until administrator explicitly approves
                return PolicyDecision(
                    decision="FLAG",
                    is_permitted=False,
                    requires_approval=True,
                    sanitization_applied=False,
                    sanitized_prompt=None,
                    effective_prompt=pre_res.normalized_text,
                    risk_score=risk_res.risk_score,
                    risk_level=risk_res.risk_level,
                    explanation=f"[APPROVAL REQUIRED] {risk_res.explanation}",
                    triggered_indicators=risk_res.triggered_indicators,
                    preprocessor_result=pre_res,
                    detection_result=det_res,
                    risk_result=risk_res,
                    ai_analysis_result=ai_res
                )

        # Policy Branch 4: BLOCK
        return PolicyDecision(
            decision="BLOCK",
            is_permitted=False,
            requires_approval=False,
            sanitization_applied=False,
            sanitized_prompt=None,
            effective_prompt="",
            risk_score=risk_res.risk_score,
            risk_level=risk_res.risk_level,
            explanation=risk_res.explanation,
            triggered_indicators=risk_res.triggered_indicators,
            preprocessor_result=pre_res,
            detection_result=det_res,
            risk_result=risk_res,
            ai_analysis_result=ai_res
        )

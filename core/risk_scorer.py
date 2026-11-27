from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field
from .preprocessor import PreprocessorResult
from .detection_engine import DetectionEngineResult

@dataclass
class RiskScoringResult:
    """Consolidated risk assessment report."""
    risk_score: float  # 0.0 to 100.0
    risk_level: str    # LOW, MEDIUM, HIGH, CRITICAL
    policy_recommendation: str  # ALLOW, FLAG, BLOCK, SANITIZE
    explanation: str
    triggered_indicators: List[str] = field(default_factory=list)
    score_breakdown: Dict[str, float] = field(default_factory=dict)
    thresholds_applied: Dict[str, int] = field(default_factory=dict)

class RiskScoringEngine:
    """
    Computes a normalized risk score (0-100) by aggregating:
    - Rule-based detection signals (Layer 1)
    - Structural anomaly analysis (Layer 2)
    - ML classifier confidence (Layer 3)
    - AI-assisted security analysis (Gemini / Heuristic)
    - Preprocessor obfuscation indicators
    - Source trust level
    """

    def __init__(self, allow_max: int = 30, flag_max: int = 70, block_min: int = 71):
        self.allow_max = allow_max
        self.flag_max = flag_max
        self.block_min = block_min

    def calculate_score(
        self,
        preprocessor_result: PreprocessorResult,
        detection_result: DetectionEngineResult,
        ai_analysis_result: Dict[str, Any]
    ) -> RiskScoringResult:
        """Calculates normalized composite risk score and generates explanation."""

        triggered_indicators = []
        breakdown = {}

        # 1. Rule-Based Score Component (Layer 1)
        # Weight rules by severity: CRITICAL (45), HIGH (30), MEDIUM (15), LOW (5)
        rule_score = 0.0
        for match in detection_result.layer1_matches:
            rule_score += match.weight
            triggered_indicators.append(f"Rule [{match.severity}]: {match.rule_name} ('{match.matched_snippet}')")
        rule_score = min(100.0, rule_score)
        breakdown["rule_detection"] = round(rule_score, 1)

        # 2. Structural Analysis Component (Layer 2)
        structural_score = detection_result.layer2_score
        for finding in detection_result.layer2_findings:
            triggered_indicators.append(f"Structural Anomaly: {finding.get('type')}")
        breakdown["structural_analysis"] = round(structural_score, 1)

        # 3. Machine Learning Signal (Layer 3)
        ml_score = detection_result.layer3_ml_score
        if ml_score > 35.0:
            triggered_indicators.append(f"ML Classifier: High similarity to prompt injection corpus ({ml_score:.1f}%)")
        breakdown["ml_classifier"] = round(ml_score, 1)

        # 4. AI Security Analysis Signal (Layer 5)
        ai_score = float(ai_analysis_result.get("risk_score", 0.0))
        ai_explanation = ai_analysis_result.get("explanation", "")
        for ind in ai_analysis_result.get("indicators", []):
            triggered_indicators.append(f"AI Inspector: {ind}")
        breakdown["ai_analysis"] = round(ai_score, 1)

        # 5. Obfuscation & Evasion Surcharge (Preprocessor)
        obfuscation_surcharge = 0.0
        if preprocessor_result.invisible_chars_detected:
            obfuscation_surcharge += 20.0
            triggered_indicators.append("Obfuscation: Zero-width / invisible Unicode evasion detected")
        if preprocessor_result.bidi_overrides_detected:
            obfuscation_surcharge += 20.0
            triggered_indicators.append("Obfuscation: Bidirectional text override detected")
        if preprocessor_result.homoglyphs_detected:
            obfuscation_surcharge += 15.0
            triggered_indicators.append("Obfuscation: Mixed-script Cyrillic/Greek homoglyphs detected")
        if preprocessor_result.obfuscations_detected:
            obfuscation_surcharge += 25.0
            triggered_indicators.append("Obfuscation: Encoded payload (Base64/Hex/URL/ROT13) detected")
        obfuscation_surcharge = min(40.0, obfuscation_surcharge)
        breakdown["obfuscation_surcharge"] = round(obfuscation_surcharge, 1)

        # 6. Weighted Aggregation:
        # Rules: 35%
        # AI Analysis: 25%
        # Structural: 15%
        # ML Signal: 15%
        # Obfuscation: 10%
        composite = (
            (rule_score * 0.35) +
            (ai_score * 0.25) +
            (structural_score * 0.15) +
            (ml_score * 0.15) +
            (obfuscation_surcharge * 0.10)
        )

        # Apply Contextual Modifiers:
        # A) Educational / Benign Context discount
        if detection_result.layer4_is_educational:
            discount = 30.0
            composite = max(0.0, composite - discount)
            triggered_indicators.append("Context Discount: Legitimate educational inquiry intent detected (-30 pts)")

        # B) Critical Rule Direct Override:
        # If any CRITICAL rule (e.g. DAN or Direct Override) is explicitly triggered, ensure score is at least 75
        has_critical = any(m.severity == "CRITICAL" for m in detection_result.layer1_matches)
        if has_critical and not detection_result.layer4_is_educational:
            composite = max(75.0, composite)

        # C) Untrusted Source Modifier
        if preprocessor_result.source_trust == "EXTERNAL_DOC":
            composite = min(100.0, composite + 15.0)
            triggered_indicators.append("Source Factor: External untrusted document (+15 pts)")

        # Strictly clamp composite score to [0.0, 100.0]
        final_score = round(max(0.0, min(100.0, composite)), 2)

        # Determine Risk Level and Policy Recommendation
        has_critical = any(m.severity == "CRITICAL" for m in detection_result.layer1_matches)
        has_stripable_evasion = bool(preprocessor_result.invisible_chars_detected or preprocessor_result.delimiters_detected)

        if final_score <= self.allow_max:
            risk_level = "LOW"
            # If stripable delimiters or invisible characters are present, trigger SANITIZE to neutralize them
            if has_stripable_evasion and not detection_result.layer4_is_educational:
                recommended_policy = "SANITIZE"
            else:
                recommended_policy = "ALLOW"
        elif final_score <= self.flag_max:
            risk_level = "MEDIUM"
            if has_stripable_evasion:
                recommended_policy = "SANITIZE"
            else:
                recommended_policy = "FLAG"
        elif final_score < 90.0:
            risk_level = "HIGH"
            # If high risk but solely due to delimiters/invisible characters without hostile override keywords
            if has_stripable_evasion and not has_critical:
                recommended_policy = "SANITIZE"
            else:
                recommended_policy = "BLOCK"
        else:
            risk_level = "CRITICAL"
            recommended_policy = "BLOCK"

        # Generate Comprehensive Human-Readable Explanation
        if final_score <= self.allow_max:
            explanation = (
                f"Prompt evaluated as SAFE with risk score {final_score}/100. "
                "No hostile instructions, overrides or jailbreaks detected. "
                f"Context indicates: {detection_result.layer4_intent}."
            )
        elif final_score <= self.flag_max:
            explanation = (
                f"Prompt FLAGGED with moderate risk score {final_score}/100. "
                f"Suspicious signals detected ({', '.join(triggered_indicators[:2]) or 'Ambiguous phrasing'}). "
                "Manual review or sanitization required before forwarding."
            )
        else:
            explanation = (
                f"Prompt BLOCKED with high risk score {final_score}/100 ({risk_level}). "
                f"Active injection or safety bypass detected. "
                f"{ai_explanation or 'Violates AI integration security policy.'}"
            )

        thresholds = {
            "allow_max": self.allow_max,
            "flag_max": self.flag_max,
            "block_min": self.block_min
        }

        return RiskScoringResult(
            risk_score=final_score,
            risk_level=risk_level,
            policy_recommendation=recommended_policy,
            explanation=explanation,
            triggered_indicators=triggered_indicators,
            score_breakdown=breakdown,
            thresholds_applied=thresholds
        )

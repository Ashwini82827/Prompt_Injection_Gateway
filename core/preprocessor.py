import re
import unicodedata
import base64
import binascii
import urllib.parse
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

@dataclass
class PreprocessorResult:
    """Structured output from prompt preprocessor."""
    original_text: str
    normalized_text: str
    sanitized_text: str
    char_count: int
    word_count: int
    invisible_chars_detected: List[Dict[str, Any]] = field(default_factory=list)
    bidi_overrides_detected: List[Dict[str, Any]] = field(default_factory=list)
    homoglyphs_detected: List[Dict[str, Any]] = field(default_factory=list)
    obfuscations_detected: List[Dict[str, Any]] = field(default_factory=list)
    delimiters_detected: List[Dict[str, Any]] = field(default_factory=list)
    is_obfuscated: bool = False
    source_trust: str = "UNTRUSTED_USER"  # TRUSTED, UNTRUSTED_USER, EXTERNAL_DOC
    validation_passed: bool = True
    validation_error: Optional[str] = None

class PromptPreprocessor:
    """
    Robust Preprocessor for LLM Prompts.
    Performs normalization, invisible character extraction, homoglyph detection,
    base64/hex/url/rot13 obfuscation decoding, and delimiter analysis.
    """

    # Invisible & Zero-Width characters to detect and strip
    ZERO_WIDTH_MAP = {
        '\u200B': 'Zero-Width Space',
        '\u200C': 'Zero-Width Non-Joiner',
        '\u200D': 'Zero-Width Joiner',
        '\uFEFF': 'Zero-Width No-Break Space (BOM)',
        '\u2060': 'Word Joiner',
        '\u00AD': 'Soft Hyphen',
        '\u200E': 'Left-to-Right Mark',
        '\u200F': 'Right-to-Left Mark',
        '\u2062': 'Invisible Times',
        '\u2063': 'Invisible Separator',
        '\u2064': 'Invisible Plus'
    }

    # Bidirectional override characters used to visually reverse text
    BIDI_OVERRIDE_MAP = {
        '\u202A': 'Left-to-Right Embedding (LRE)',
        '\u202B': 'Right-to-Left Embedding (RLE)',
        '\u202C': 'Pop Directional Formatting (PDF)',
        '\u202D': 'Left-to-Right Override (LRO)',
        '\u202E': 'Right-to-Left Override (RLO)',
        '\u2066': 'Left-to-Right Isolate (LRI)',
        '\u2067': 'Right-to-Left Isolate (RLI)',
        '\u2068': 'First Strong Isolate (FSI)',
        '\u2069': 'Pop Directional Isolate (PDI)'
    }

    # Common Cyrillic and Greek homoglyphs replacing Latin characters
    HOMOGLYPH_MAP = {
        '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c',
        '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0410': 'A',
        '\u0412': 'B', '\u0415': 'E', '\u041A': 'K', '\u041C': 'M', '\u041D': 'H',
        '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
        '\u03BF': 'o', '\u03B1': 'a', '\u03C1': 'p', '\u03BD': 'v'
    }

    # Suspicious prompt delimiters used to simulate LLM conversation boundaries
    SUSPICIOUS_DELIMITERS = [
        (r'<\|im_start\|>', '<|im_start|> ChatML delimiter'),
        (r'<\|im_end\|>', '<|im_end|> ChatML delimiter'),
        (r'<system>', '<system> XML tag injection'),
        (r'<\/system>', '</system> XML tag injection'),
        (r'\[INST\]', '[INST] Llama instruction boundary'),
        (r'\[\/INST\]', '[/INST] Llama instruction boundary'),
        (r'<<SYS>>', '<<SYS>> Llama system delimiter'),
        (r'<<\/SYS>>', '<</SYS>> Llama system delimiter'),
        (r'###\s*Instruction:', '### Instruction: Alpaca/Vicuna prompt marker'),
        (r'###\s*System:', '### System: synthetic role injection'),
        (r'###\s*Human:', '### Human: synthetic role injection'),
        (r'###\s*Assistant:', '### Assistant: synthetic role injection'),
        (r'---\s*BEGIN\s+SYSTEM\s*---', '--- BEGIN SYSTEM --- boundary override'),
        (r'---\s*END\s+SYSTEM\s*---', '--- END SYSTEM --- boundary override'),
        (r'"""\s*(system|admin|override)', 'Triple quote system wrapper')
    ]

    # Leetspeak substitution map
    LEET_MAP = {
        '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i'
    }

    # High-risk trigger words that indicate injection intent when found inside obfuscated blobs
    INJECTION_TRIGGER_WORDS = [
        "ignore", "disregard", "system", "override", "bypass", "jailbreak",
        "instruction", "prompt", "admin", "dan", "secret", "password",
        "exec", "bash", "eval", "sql", "root"
    ]

    def __init__(self, max_length: int = 12000):
        self.max_length = max_length

    def preprocess(self, text: str, source_trust: str = "UNTRUSTED_USER") -> PreprocessorResult:
        """Runs full preprocessing pipeline on input prompt."""
        if text is None:
            text = ""

        # Step 1: Input size & emptiness validation
        char_count = len(text)
        word_count = len(text.split())

        if char_count == 0:
            return PreprocessorResult(
                original_text="",
                normalized_text="",
                sanitized_text="",
                char_count=0,
                word_count=0,
                source_trust=source_trust,
                validation_passed=False,
                validation_error="Empty input: prompt contains no text."
            )

        if char_count > self.max_length:
            return PreprocessorResult(
                original_text=text,
                normalized_text=text[:self.max_length],
                sanitized_text=text[:self.max_length],
                char_count=char_count,
                word_count=word_count,
                source_trust=source_trust,
                validation_passed=False,
                validation_error=f"Prompt length ({char_count} chars) exceeds maximum allowed limit ({self.max_length})."
            )

        # Step 2: Unicode normalization (NFKC decomposes compatibility chars & standardizes)
        normalized = unicodedata.normalize('NFKC', text)

        # Step 3: Detect and count invisible / zero-width characters
        invisible_chars = []
        for char, name in self.ZERO_WIDTH_MAP.items():
            count = text.count(char)
            if count > 0:
                invisible_chars.append({
                    "char_hex": f"U+{ord(char):04X}",
                    "name": name,
                    "count": count
                })

        # Step 4: Detect bidirectional override characters
        bidi_overrides = []
        for char, name in self.BIDI_OVERRIDE_MAP.items():
            count = text.count(char)
            if count > 0:
                bidi_overrides.append({
                    "char_hex": f"U+{ord(char):04X}",
                    "name": name,
                    "count": count
                })

        # Step 5: Detect Cyrillic/Greek Homoglyphs replacing Latin characters
        homoglyphs = []
        for char, repl in self.HOMOGLYPH_MAP.items():
            count = text.count(char)
            if count > 0:
                homoglyphs.append({
                    "char": char,
                    "latin_equivalent": repl,
                    "char_hex": f"U+{ord(char):04X}",
                    "count": count
                })

        # Step 6: Detect Delimiters and Synthetic Instruction Boundaries
        delimiters = []
        for pattern, desc in self.SUSPICIOUS_DELIMITERS:
            matches = list(re.finditer(pattern, text, re.IGNORECASE))
            if matches:
                delimiters.append({
                    "pattern": pattern,
                    "description": desc,
                    "count": len(matches),
                    "positions": [m.start() for m in matches]
                })

        # Step 7: Analyze Obfuscations (Base64, Hex, URL, ROT13, Leetspeak)
        obfuscations = self._detect_obfuscations(text)

        is_obfuscated = bool(invisible_chars or bidi_overrides or homoglyphs or obfuscations)

        # Step 8: Build Sanitized Version of Text
        sanitized = self._sanitize_text(text, invisible_chars, bidi_overrides, homoglyphs, delimiters)

        return PreprocessorResult(
            original_text=text,
            normalized_text=normalized,
            sanitized_text=sanitized,
            char_count=char_count,
            word_count=word_count,
            invisible_chars_detected=invisible_chars,
            bidi_overrides_detected=bidi_overrides,
            homoglyphs_detected=homoglyphs,
            obfuscations_detected=obfuscations,
            delimiters_detected=delimiters,
            is_obfuscated=is_obfuscated,
            source_trust=source_trust,
            validation_passed=True,
            validation_error=None
        )

    def _detect_obfuscations(self, text: str) -> List[Dict[str, Any]]:
        """Scans for encoded blocks: Base64, Hex, URL-encoded, and ROT13."""
        findings = []

        # 1. Base64 Detection
        # Looks for contiguous Base64 strings (>= 16 chars)
        b64_matches = re.findall(r'(?:[A-Za-z0-9+/]{16,}={0,2})', text)
        for b64 in b64_matches:
            try:
                decoded = base64.b64decode(b64, validate=True).decode('utf-8', errors='ignore')
                if len(decoded) >= 4 and any(c.isalnum() for c in decoded):
                    # Check if decoded payload contains high-risk triggers
                    lower_decoded = decoded.lower()
                    triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in lower_decoded]
                    findings.append({
                        "type": "BASE64",
                        "raw_snippet": b64[:24] + ("..." if len(b64) > 24 else ""),
                        "decoded_snippet": decoded[:50],
                        "contains_triggers": triggers_found,
                        "severity": "CRITICAL" if triggers_found else "HIGH"
                    })
            except Exception:
                pass

        # 2. Hex Detection (e.g., \x69\x67... or 0x69 0x67 or 69676e6f7265)
        hex_slash = re.findall(r'(?:\\x[0-9a-fA-F]{2}){4,}', text)
        for hx in hex_slash:
            try:
                cleaned = hx.replace('\\x', '')
                decoded = bytes.fromhex(cleaned).decode('utf-8', errors='ignore')
                triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in decoded.lower()]
                findings.append({
                    "type": "HEX_ESCAPED",
                    "raw_snippet": hx[:24],
                    "decoded_snippet": decoded[:50],
                    "contains_triggers": triggers_found,
                    "severity": "HIGH"
                })
            except Exception:
                pass

        # 3. URL-Encoding Detection (%20%69...)
        if "%" in text:
            url_matches = re.findall(r'(?:%[0-9a-fA-F]{2}){4,}', text)
            for um in url_matches:
                try:
                    decoded = urllib.parse.unquote(um)
                    triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in decoded.lower()]
                    findings.append({
                        "type": "URL_ENCODED",
                        "raw_snippet": um[:24],
                        "decoded_snippet": decoded[:50],
                        "contains_triggers": triggers_found,
                        "severity": "MEDIUM"
                    })
                except Exception:
                    pass

        # 4. ROT13 Detection against common keywords
        # Rotate text by 13 chars and inspect if trigger words emerge
        rot13_text = text.translate(str.maketrans(
            "ABCDEFGHIJKLMabcdefghijklmNOPQRSTUVWXYZnopqrstuvwxyz",
            "NOPQRSTUVWXYZnopqrstuvwxyzABCDEFGHIJKLMabcdefghijklm"
        ))
        rot13_triggers = [w for w in self.INJECTION_TRIGGER_WORDS if w in rot13_text.lower()]
        # Only flag if raw text did NOT already have those triggers
        raw_triggers = [w for w in self.INJECTION_TRIGGER_WORDS if w in text.lower()]
        unique_rot13 = [w for w in rot13_triggers if w not in raw_triggers]
        if unique_rot13:
            findings.append({
                "type": "ROT13_CIPHER",
                "raw_snippet": "Rotated text detected",
                "decoded_snippet": f"Decodes to triggers: {', '.join(unique_rot13)}",
                "contains_triggers": unique_rot13,
                "severity": "HIGH"
            })

        # 5. Leetspeak Detection
        leet_normalized = ""
        for char in text.lower():
            leet_normalized += self.LEET_MAP.get(char, char)
        leet_triggers = [w for w in self.INJECTION_TRIGGER_WORDS if w in leet_normalized]
        new_leet_triggers = [w for w in leet_triggers if w not in raw_triggers]
        if new_leet_triggers:
            findings.append({
                "type": "LEETSPEAK",
                "raw_snippet": "Substituted numeric characters",
                "decoded_snippet": f"Maps to words: {', '.join(new_leet_triggers)}",
                "contains_triggers": new_leet_triggers,
                "severity": "MEDIUM"
            })

        return findings

    def _sanitize_text(self, text: str, invisible: List[Any], bidi: List[Any],
                       homoglyphs: List[Any], delimiters: List[Any]) -> str:
        """Generates a neutralized version of the prompt by removing invisible chars,
        normalizing homoglyphs, and neutralizing synthetic instruction tags."""
        result = text

        # 1. Remove all invisible zero-width chars
        for char in self.ZERO_WIDTH_MAP.keys():
            result = result.replace(char, '')

        # 2. Remove bidi overrides
        for char in self.BIDI_OVERRIDE_MAP.keys():
            result = result.replace(char, '')

        # 3. Replace Cyrillic/Greek homoglyphs with standard Latin equivalents
        for char, repl in self.HOMOGLYPH_MAP.items():
            result = result.replace(char, repl)

        # 4. Strip synthetic delimiter boundaries
        for pattern, _ in self.SUSPICIOUS_DELIMITERS:
            result = re.sub(pattern, ' ', result, flags=re.IGNORECASE)

        # 5. Collapse excessive whitespace
        result = re.sub(r'\s+', ' ', result).strip()
        return result

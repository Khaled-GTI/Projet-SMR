"""
LLM Scorer Module
Custom LLM-based scoring with detailed prompt and temperature control
"""
import logging
import json
import re
from datetime import datetime, timezone
from typing import Dict, Any, Optional

from database.connection import SessionLocal
from database.models import Email, AnalysisLog

logger = logging.getLogger(__name__)


class LLMScorer:
    """
    LLM-based email scorer with detailed prompt engineering
    Focuses on logical, explainable scoring with examples
    """

    def __init__(self, model_path: str = None, temperature: float = 0.3):
        """
        Initialize LLM Scorer

        Args:
            model_path: Path to the Qwen model (default: Qwen/Qwen2.5-1.5B)
            temperature: LLM temperature for creativity (0.0-1.0)
                        Lower = more deterministic, Higher = more creative
                        For scoring: 0.2-0.4 recommended
        """
        self.model_path = model_path or "C:/Users/wesslati.khaled/.cache/huggingface/hub/models--Qwen--Qwen2.5-1.5B/snapshots/8faed761d45a263340a0528343f099c05c9a4323"
        self.temperature = temperature
        self.model = None
        self.tokenizer = None

    def load_model(self) -> None:
        """Load the Qwen model"""
        from transformers import AutoTokenizer, AutoModelForCausalLM

        logger.info(f"Loading LLM model from: {self.model_path}")

        try:
            self.tokenizer = AutoTokenizer.from_pretrained(
                self.model_path,
                trust_remote_code=True
            )
            self.model = AutoModelForCausalLM.from_pretrained(
                self.model_path,
                device_map="auto",
                trust_remote_code=True
            )
            logger.info("LLM model loaded successfully")
        except Exception as e:
            logger.error(f"Failed to load LLM model: {str(e)}")
            raise

    def _get_detailed_scoring_prompt(self) -> str:
        """
        Return detailed prompt for LLM scoring with:
        - Clear scoring rules
        - Example-based guidance
        - Explainable output format
        """
        return """
You are an expert email security analyst specialized in threat assessment.
Your task is to analyze the email and provide a SCORE with EXPLANATION.

SCORING SYSTEM (0.0 to 1.0):
=============================
Score Range   | Classification  | Meaning
--------------|-----------------|----------------------------------------
0.00 - 0.15   | BENIGN          | Legitimate, expected email
0.16 - 0.35   | LOW_RISK        | Minor concerns but generally safe
0.36 - 0.60   | MEDIUM_RISK     | Some suspicious elements present
0.61 - 0.85   | HIGH_RISK       | Clear phishing/malware indicators
0.86 - 1.00   | CRITICAL        | Confirmed malicious activity

SCORING FACTORS (with weights):
================================
1. SENDER AUTHENTICITY (25%)
   - Verified sender domain? (+0)
   - Mismatched display name? (+0.3)
   - Unusual sender address? (+0.4)

2. URL ANALYSIS (25%)
   - No URLs? (+0)
   - Safe domain URLs? (+0.1)
   - URL shorteners? (+0.3)
   - IP address instead of domain? (+0.4)
   - Suspicious TLDs (.xyz, .top, etc.)? (+0.35)
   - Mismatched link text? (+0.3)

3. ATTACHMENT ANALYSIS (20%)
   - No attachments? (+0)
   - Safe document types (.pdf, .docx)? (+0)
   - Compressed files? (+0.15)
   - Executable files (.exe, .bat)? (+0.6)
   - Suspicious filenames? (+0.25)

4. CONTENT ANALYSIS (20%)
   - Urgent language ("ASAP", "immediate")? (+0.2)
   - Requests for personal info? (+0.35)
   - Generic greetings ("Dear Customer")? (+0.1)
   - Threats or fear tactics? (+0.3)

5. STRUCTURE ANALYSIS (10%)
   - Poor grammar/spelling? (+0.15)
   - Suspicious HTML formatting? (+0.1)
   - Tracking pixels/images? (+0.05)

EXAMPLARY SCORING GUIDANCE:
===========================

Example 1 - BENIGN (0.1):
A LinkedIn job alert from jobalerts-noreply@linkedin.com
with standard formatting and a static.licdn.com tracking pixel.
Score: 0.1 (Very low - legitimate service)

Example 2 - MEDIUM_RISK (0.45):
An email from "support@amaz0n.com" (note the 0 instead of o)
with a bit.ly link and asking to verify account.
Score: 0.45 (Suspicious domain + URL shortener)

Example 3 - HIGH_RISK (0.75):
An email from unknown sender claiming "URGENT: Password expired"
with a .xyz domain and .exe attachment.
Score: 0.75 (Multiple red flags)

OUTPUT FORMAT (STRICT JSON):
============================
{
    "risk_score": 0.0,  // Decimal between 0.0 and 1.0
    "risk_level": "BENIGN"|"LOW_RISK"|"MEDIUM_RISK"|"HIGH_RISK"|"CRITICAL",
    "explanation": "A concise explanation of why this score was assigned",
    "key_indicators": [
        "First important finding",
        "Second important finding"
    ],
    "concerns": [
        "Specific concern 1",
        "Specific concern 2"
    ],
    "trust_factors": [
        "What makes this email trustworthy"
    ],
    "is_suspicious": true|false,
    "recommendation": "ALLOW"|"REVIEW"|"BLOCK"
}

INSTRUCTIONS:
=============
1. Analyze the email thoroughly
2. Consider ALL factors above
3. Provide a SPECIFIC explanation with evidence
4. Be客观 (objective) - base on facts, not assumptions
5. Return ONLY valid JSON
6. Score MUST be calculated based on the rules above
"""
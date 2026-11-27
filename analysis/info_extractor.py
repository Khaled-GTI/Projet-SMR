"""
Info Extractor Module
Extracts key information from emails using Qwen LLM
"""
import logging
import json
import re
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List

from database.connection import SessionLocal
from database.models import Email, AnalysisLog

logger = logging.getLogger(__name__)


class InfoExtractor:
    """Extracts and analyzes information from emails using Qwen LLM"""

    def __init__(self):
        self.model = None
        self.tokenizer = None
        self.model_path = None

    def load_model(self, model_path: str = None) -> None:
        """Load Qwen model for text analysis"""
        from transformers import AutoTokenizer, AutoModelForCausalLM

        self.model_path = model_path or "C:/Users/wesslati.khaled/.cache/huggingface/hub/models--Qwen--Qwen2.5-1.5B/snapshots/8faed761d45a263340a0528343f099c05c9a4323"
        logger.info(f"Loading Qwen model from: {self.model_path}")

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
            logger.info("Qwen model loaded successfully")
        except Exception as e:
            logger.error(f"Failed to load Qwen model: {str(e)}")
            raise

    def _get_detailed_prompt(self) -> str:
        """Return detailed prompt for LLM analysis with scoring logic"""
        return """
You are an expert email security analyst. Analyze the email below and provide a security assessment with a LOGICAL RISK SCORE.

RISK SCORE SCALE (0.0 to 1.0):
==============================
Score Range   | Classification  | What it Means
--------------|-----------------|----------------------------------------
0.00 - 0.15   | BENIGN          | Legitimate, expected email from trusted source
0.16 - 0.35   | LOW_RISK        | Minor concerns but generally safe
0.36 - 0.60   | MEDIUM_RISK     | Some suspicious elements present
0.61 - 0.85   | HIGH_RISK       | Clear phishing/malware indicators
0.86 - 1.00   | CRITICAL        | Confirmed malicious activity

SCORING FACTORS (with impact on score):
========================================

1. SENDER AUTHENTICITY (25% weight)
   - Verified sender domain (linkedin.com, gmail.com, etc.)? -> NO SCORE IMPACT
   - Mismatched display name vs email? -> +0.3
   - Unusual sender address? -> +0.4

2. URL ANALYSIS (25% weight)
   - No URLs? -> NO SCORE IMPACT
   - Safe domain URLs (static.licdn.com, linkedin.com)? -> +0.05
   - URL shorteners (bit.ly, tinyurl)? -> +0.25
   - IP address instead of domain? -> +0.4
   - Suspicious TLDs (.xyz, .top, .click)? -> +0.3
   - Mismatched link text? -> +0.2

3. ATTACHMENT ANALYSIS (20% weight)
   - No attachments? -> NO SCORE IMPACT
   - Safe document types (.pdf, .docx)? -> +0.1
   - Compressed files (.zip, .rar)? -> +0.15
   - Executable files (.exe, .bat)? -> +0.6

4. CONTENT ANALYSIS (20% weight)
   - Urgent language ("ASAP", "immediate", "24 hours")? -> +0.2
   - Requests for personal info (password, account)? -> +0.35
   - Generic greetings ("Dear Customer")? -> +0.1
   - Threats or fear tactics? -> +0.3

5. STRUCTURE ANALYSIS (10% weight)
   - Poor grammar/spelling? -> +0.15
   - Suspicious HTML formatting? -> +0.1

EXAMPLES (IMPORTANT - Use these as reference):
===============================================

Example 1 - BENIGN (Score: 0.08)
Email: LinkedIn job alert from jobalerts-noreply@linkedin.com
- Sender: linkedin.com (verified domain) -> +0.05
- URLs: static.licdn.com (safe) -> +0.05
- No suspicious content -> +0
- FINAL SCORE: 0.10 (BENIGN)

Example 2 - MEDIUM_RISK (Score: 0.45)
Email: "Urgent: Account verification needed" from support@amaz0n.com (note 0)
- Sender: Suspicious domain (amaz0n.com) -> +0.35
- Content: "verify your account" -> +0.3
- FINAL SCORE: 0.45 (MEDIUM_RISK)

Example 3 - HIGH_RISK (Score: 0.78)
Email: "Invoice attached" from unknown sender with .exe attachment
- Sender: Unknown/unusual -> +0.4
- Attachment: .exe file -> +0.6
- FINAL SCORE: 0.78 (HIGH_RISK)

OUTPUT FORMAT (STRICT JSON - NO OTHER TEXT):
============================================
{
    "risk_score": 0.0,          // Decimal between 0.0 and 1.0
    "risk_level": "BENIGN"|"LOW_RISK"|"MEDIUM_RISK"|"HIGH_RISK"|"CRITICAL",
    "email_type": "PHISHING"|"SPAM"|"MALWARE"|"BENIGN"|"UNKNOWN",
    "explanation": "Explain your scoring decision in 2-3 sentences, referencing specific elements from the email",
    "evidence": [
        "List each factor that affected the score",
        "Show how you calculated the final score"
    ],
    "indicators": [
        "List suspicious elements found"
    ],
    "extracted_entities": {
        "urls": ["all URLs found in the email"],
        "attachments": ["all attachment filenames"],
        "emails": ["all email addresses found"]
    },
    "urgency_level": "NONE"|"LOW"|"MEDIUM"|"HIGH"|"URGENT",
    "is_suspicious": true|false
}

INSTRUCTIONS:
=============
1. Analyze the email THOROUGHLY
2. Reference SPECIFIC content from the email
3. Calculate score based on factors above
4. Provide CLEAR explanation with evidence
5. Return ONLY valid JSON matching the format above
6. Be objective - base on facts, not assumptions
7. If uncertain, mark as UNKNOWN but explain why
"""
    def extract_information(self, email: Email, prompt: str = None) -> Dict[str, Any]:
        """
        Extract information from email using LLM
        Returns structured analysis results
        """
        if self.model is None:
            self.load_model(self.model_path)

        # Prepare email content for analysis
        email_content = self._prepare_email_content(email)

        # Use detailed prompt
        default_prompt = self._get_detailed_prompt()

        prompt = prompt or default_prompt

        try:
            # Prepare messages for Qwen
            messages = [
                {"role": "system", "content": "You are an expert security analyst. Always respond with valid JSON following the exact format specified."},
                {"role": "user", "content": f"{prompt}\n\n=== EMAIL TO ANALYZE ===\n{email_content}"}
            ]

            # Generate analysis
            text = self.tokenizer.apply_chat_template(
                messages,
                tokenize=False,
                add_generation_prompt=True
            )

            model_inputs = self.tokenizer([text], return_tensors="pt").to(self.model.device)
            generated_ids = self.model.generate(
                **model_inputs,
                max_new_tokens=1024,
                temperature=0.3,  # Moderate temperature for balanced analysis and explanation
                do_sample=True
            )

            # Decode response
            response = self.tokenizer.batch_decode(
                generated_ids,
                skip_special_tokens=True
            )[0]

            # Extract JSON from response
            analysis_result = self._extract_json_from_response(response)

            return {
                "success": True,
                "email_id": email.id,
                "analysis_type": "INFO_EXTRACTION",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "structured_result": analysis_result
            }

        except Exception as e:
            logger.error(f"Error during LLM analysis: {str(e)}")
            return {
                "success": False,
                "email_id": email.id,
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }

    def _prepare_email_content(self, email: Email) -> str:
        """Prepare email content for analysis"""
        content = f"SUBJECT: {email.subject}\n"
        content += f"FROM: {email.sender_name} <{email.sender_email}>\n"
        content += f"DATE: {email.received_at}\n"
        content += f"TO: {email.to}\n\n"
        content += "BODY TEXT:\n"
        content += email.body[:5000] if email.body else "No text content"
        content += "\n\n[END OF EMAIL]"
        return content

    def _extract_json_from_response(self, response: str) -> Dict[str, Any]:
        """Extract JSON from LLM response"""
        try:
            # Try to find JSON in response
            json_match = re.search(r'\{[\s\S]*\}', response)
            if json_match:
                result = json.loads(json_match.group())
                # Ensure required fields exist
                required_fields = ['threat_level', 'email_type', 'risk_score', 'indicators', 'analysis_notes']
                for field in required_fields:
                    if field not in result:
                        result[field] = 'UNKNOWN' if field in ['threat_level', 'email_type'] else []
                return result
        except json.JSONDecodeError:
            pass

        return {
            "threat_level": "UNKNOWN",
            "email_type": "UNKNOWN",
            "risk_score": 0.5,
            "indicators": ["Could not parse JSON response"],
            "excluded_indicators": [],
            "extracted_entities": {"urls": [], "attachments": [], "emails": []},
            "urgency_level": "UNKNOWN",
            "sentiment": "NEUTRAL",
            "language": "unknown",
            "analysis_notes": "Could not parse JSON from LLM response",
            "evidence_for_score": []
        }

    def save_analysis_log(self, email_id: int, result: Dict[str, Any]) -> AnalysisLog:
        """Save analysis result to database"""
        db = SessionLocal()
        try:
            log = AnalysisLog(
                email_id=email_id,
                analysis_type="INFO_EXTRACTION",
                result=result,
                score_contributions={
                    "threat_level_score": self._threat_score_from_result(result),
                    "urgency_score": self._urgency_score_from_result(result)
                }
            )
            db.add(log)
            db.commit()
            db.refresh(log)
            return log
        finally:
            db.close()

    def _threat_score_from_result(self, result: Dict) -> float:
        """Convert threat level to numeric score"""
        threat_map = {"LOW": 0.1, "MEDIUM": 0.5, "HIGH": 0.8, "CRITICAL": 1.0}
        structured = result.get("structured_result", {})
        level = structured.get("threat_level", "LOW")
        return threat_map.get(level, 0.1)

    def _urgency_score_from_result(self, result: Dict) -> float:
        """Convert urgency level to numeric score"""
        urgency_map = {"NONE": 0.0, "LOW": 0.25, "MEDIUM": 0.5, "HIGH": 0.75, "URGENT": 1.0}
        structured = result.get("structured_result", {})
        level = structured.get("urgency_level", "NONE")
        return urgency_map.get(level, 0.0)


def analyze_email(email: Email, model_path: str = None) -> Dict[str, Any]:
    """
    Convenience function to analyze a single email

    Note: model_path is accepted but not used directly.
    The InfoExtractor loads the model from its own configuration.
    """
    extractor = InfoExtractor()
    # If model_path provided, set it on extractor before analysis
    if model_path:
        extractor.model_path = model_path
    result = extractor.extract_information(email)

    if result.get("success"):
        log = extractor.save_analysis_log(email.id, result)
        result["analysis_log_id"] = log.id

    return result


def send_analysis_email(recipient_email: str, analysis_results: Dict[str, Any], email_obj: Email = None) -> bool:
    """
    Send analysis results via email
    Returns True if successful
    """
    import smtplib
    from email.mime.text import MIMEText
    from email.mime.multipart import MIMEMultipart

    try:
        smtp_server = "smtp.gmail.com"
        smtp_port = 587
        sender_email = "your.email@gmail.com"
        sender_password = "your_app_password"

        msg = MIMEMultipart()
        msg["From"] = sender_email
        msg["To"] = recipient_email
        msg["Subject"] = f"Email Analysis Report: {email_obj.subject if email_obj else 'Analysis Summary'}"

        body = f"""
        Email Analysis Report
        =====================

        Analysis Timestamp: {datetime.now(timezone.utc).isoformat()}

        Email Details:
        --------------
        Subject: {email_obj.subject if email_obj else 'N/A'}
        From: {email_obj.sender_email if email_obj else 'N/A'}
        Status: {analysis_results.get('summary', {}).get('overall_status', 'N/A')}

        Analysis Results:
        -----------------
        Risk Score: {analysis_results.get('summary', {}).get('risk_score', 'N/A')}
        Decision: {analysis_results.get('summary', {}).get('final_decision', 'N/A')}

        Detailed Results:
        -----------------
        See attached JSON for full analysis.

        --
        This is an automated message from the Email Analyzer system.
        """
        msg.attach(MIMEText(body, "plain"))

        server = smtplib.SMTP(smtp_server, smtp_port)
        server.starttls()
        server.login(sender_email, sender_password)
        text = msg.as_string()
        server.sendmail(sender_email, recipient_email, text)
        server.quit()

        return True

    except Exception as e:
        logger.error(f"Failed to send analysis email: {str(e)}")
        return False


if __name__ == "__main__":
    import sys
    from database.connection import init_db

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    print("=" * 60)
    print("Info Extractor - Test Module")
    print("=" * 60)

    init_db()
    print("Database initialized.")

    db = SessionLocal()
    try:
        email = db.query(Email).first()
        if not email:
            print("\nNo emails found in database. Please run email fetcher first.")
            sys.exit(1)

        print(f"\nAnalyzing email: {email.subject}")
        print(f"From: {email.sender_email}")

        extractor = InfoExtractor()
        result = extractor.extract_information(email)

        print("\n" + "=" * 60)
        print("ANALYSIS RESULT")
        print("=" * 60)
        print(json.dumps(result, indent=2, default=str))

    finally:
        db.close()
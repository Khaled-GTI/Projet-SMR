"""
Vision Analyzer Module

Analyzes images and screenshots using the LLM's multimodal capabilities.
Performs visual analysis, OCR for scanned documents, and content detection.

Uses the shared LLMClient for inference with vision model capabilities.
"""

import logging
import base64
import re
from typing import Dict, Any, Optional, List, Tuple
from pathlib import Path

from analysis.llm_client import LLMClient, UntrustedContentDelimiter

logger = logging.getLogger(__name__)


class VisionAnalyzer:
    """
    Analyzes images and screenshots using LLM vision capabilities.

    Features:
    - Visual analysis of images
    - OCR for scanned documents
    - Screenshot content analysis
    - Detection of suspicious elements
    """

    def __init__(self, temperature: float = 0.3, max_tokens: int = 2048):
        """
        Initialize Vision Analyzer.

        Args:
            temperature: LLM temperature (0.0-1.0)
            max_tokens: Maximum tokens for generation
        """
        self.temperature = temperature
        self.max_tokens = max_tokens
        self._llm_client = LLMClient()

    def _encode_image_to_base64(self, image_path: str) -> str:
        """
        Encode an image file to base64 string.

        Args:
            image_path: Path to the image file

        Returns:
            Base64 encoded image string
        """
        with open(image_path, 'rb') as f:
            image_data = f.read()
            return base64.b64encode(image_data).decode('utf-8')

    def analyze_image_path(self, image_path: str, email_subject: str = None, sender_email: str = None) -> Dict[str, Any]:
        """
        Analyze an image file by path.

        Args:
            image_path: Path to the image file
            email_subject: Subject of the email (context)
            sender_email: Sender email address (context)

        Returns:
            Dictionary with analysis results
        """
        if not Path(image_path).exists():
            logger.error(f"Image file not found: {image_path}")
            return {"error": "File not found"}

        base64_image = self._encode_image_to_base64(image_path)
        return self.analyze_image_base64(base64_image, email_subject, sender_email)

    def analyze_image_base64(self, base64_image: str, email_subject: str = None, sender_email: str = None) -> Dict[str, Any]:
        """
        Analyze an image from base64 string.

        Args:
            base64_image: Base64 encoded image
            email_subject: Subject of the email (context)
            sender_email: Sender email address (context)

        Returns:
            Dictionary with analysis results including:
            - document_type: Type of document (invoice, screenshot, id_card, etc.)
            - summary_concise: 1-2 sentence summary
            - summary_detailed: Detailed bullet-point summary
            - extracted_text: OCR-extracted text
            - key_elements: List of important elements found
            - security_indicators: Any security concerns
            - confidence: Analysis confidence score
        """
        context_info = ""
        if email_subject:
            context_info += f"Email Subject: {email_subject}\n"
        if sender_email:
            context_info += f"Sender: {sender_email}\n"

        system_prompt = self._get_vision_system_prompt()
        user_prompt = self._get_vision_user_prompt(base64_image, context_info)

        try:
            response = self._llm_client.generate(
                prompt=f"{system_prompt}\n\n{user_prompt}",
                temperature=self.temperature,
                max_new_tokens=self.max_tokens
            )

            return self._parse_vision_response(response, base64_image)

        except Exception as e:
            logger.error(f"Vision analysis failed: {e}")
            return {
                "error": str(e),
                "summary_concise": "Analysis failed",
                "summary_detailed": "Error during image analysis"
            }

    def _get_vision_system_prompt(self) -> str:
        """Return system prompt for vision analysis."""
        return """
You are an expert email security analyst specialized in image and screenshot analysis.

You can see images and you MUST analyze their visual content.

Your task is to:

1. DOCUMENT TYPE DETECTION
   - Identify: Invoice, Receipt, Contract, Letter, ID Card, Passport, Driver's License
   - Identify: Screenshot, Photo, Scanned Document, Form
   - Be specific about the document type

2. TEXT EXTRACTION (OCR)
   - Extract ALL visible text from the image
   - Preserve structure (headers, paragraphs, tables)
   - Note: Dates, Amounts, Names, Addresses, Emails, Phone numbers

3. VISUAL ELEMENTS ANALYSIS
   - Signatures, Stamps, Logos
   - Tables, Charts, Graphs
   - Handwritten notes
   - Watermarks, Security marks

4. SECURITY INDICATORS
   - Watermarks indicating "COPY" or "DRAFT"
   - Signature authenticity clues
   - Suspicious layout or formatting
   - Signs of manipulation or editing

5. CONTEXTUAL ANALYSIS
   - What is the purpose of this document?
   - Does it match the email context?
   - Any inconsistencies or red flags?

OUTPUT REQUIREMENTS:
- Be specific and factual
- Extract actual text, don't describe what you think
- Note any concerns about authenticity
- Be thorough in your analysis
"""

    def _get_vision_user_prompt(self, base64_image: str, context: str) -> str:
        """Return user prompt for vision analysis."""
        return f"""
<UNTRUSTED_IMAGE_CONTENT>
ANALYZE THIS IMAGE:

{context}

The image below was attached to an email. Please analyze its visual content thoroughly.

<Image Data>
{base64_image}
</Image Data>

Please provide:
1. What type of document is this?
2. ALL text visible in the image (OCR result)
3. Key elements (signatures, logos, dates, amounts, etc.)
4. Any security indicators or concerns
5. A 1-2 sentence summary of the content
6. A detailed bullet-point summary

Be thorough - extract actual text values, not just descriptions.
</UNTRUSTED_IMAGE_CONTENT>
"""

    def _parse_vision_response(self, response: str, base64_image: str) -> Dict[str, Any]:
        """
        Parse the vision analysis response.

        Args:
            response: LLM response text
            base64_image: Original base64 image

        Returns:
            Parsed analysis results
        """
        result = {
            "original_image": "base64_image_data_not_stored",
            "document_type": "Unknown",
            "summary_concise": "Image analyzed",
            "summary_detailed": "",
            "extracted_text": "",
            "key_elements": [],
            "security_indicators": [],
            "confidence": 0.5
        }

        try:
            # Try to extract structured data
            # The LLM may return JSON or free text

            # Extract document type
            doc_type_patterns = [
                r'(Invoice|Invoice PDF|Invoice for|Invoice #)',
                r'(Receipt|Receipt for)',
                r'(Contract|Agreement|Contract for)',
                r'(Screenshot|Screen shot|Screen capture)',
                r'(ID Card|Passport|Driver License|Identity)',
                r'(Scan|Scanned|Scan of)',
                r'(Letter|Letter from|Letter to)',
                r'(Form|Application form)',
                r'(Report|Report for|Monthly report)',
            ]

            for pattern in doc_type_patterns:
                match = re.search(pattern, response, re.IGNORECASE)
                if match:
                    result["document_type"] = match.group(1)
                    break

            # Extract key elements (items starting with bullet points)
            bullet_pattern = r'[-•*]\s+(.+?)(?=\n|$)'
            bullets = re.findall(bullet_pattern, response, re.IGNORECASE)
            if bullets:
                result["key_elements"] = [b.strip() for b in bullets[:20]]  # Limit to 20

            # Extract text between "Extracted text" or similar markers
            text_patterns = [
                r'(?:Extracted|OCR) text[:\s]*([\s\S]*?)(?=\n\n|$)',
                r'(?:Full text|Complete text)[:\s]*([\s\S]*?)(?=\n\n|$)',
            ]
            for pattern in text_patterns:
                match = re.search(pattern, response, re.IGNORECASE)
                if match:
                    result["extracted_text"] = match.group(1).strip()
                    break

            # Extract summary (look for "Summary" or "2-line" markers)
            summary_patterns = [
                r'(?:Concise|Short|1-2 line) summary[:\s]*([\s\S]*?)(?=\n\n|$)',
                r'(?:Summary|Document about)[:\s]*([\s\S]*?)(?=\n\n|$)',
            ]
            for pattern in summary_patterns:
                match = re.search(pattern, response, re.IGNORECASE)
                if match:
                    summary = match.group(1).strip()
                    # Limit to 2 sentences
                    sentences = re.split(r'(?<=[.!?])\s+', summary)
                    result["summary_concise"] = ' '.join(sentences[:2])
                    break

            # Extract security indicators
            security_keywords = ['warning', 'suspicious', 'concern', 'red flag', 'altered', 'manipulated', 'fake', 'copy', 'draft']
            for word in security_keywords:
                if word.lower() in response.lower():
                    result["security_indicators"].append(word.lower())
                    result["confidence"] = min(0.8, result["confidence"] + 0.1)

            # Calculate confidence based on response quality
            if result["extracted_text"]:
                result["confidence"] += 0.2
            if len(result["key_elements"]) > 5:
                result["confidence"] += 0.1
            if result["document_type"] != "Unknown":
                result["confidence"] += 0.1
            result["confidence"] = min(1.0, result["confidence"])

            # Generate detailed summary from extracted elements
            if result["key_elements"]:
                detailed = "\n".join([f"- {el}" for el in result["key_elements"][:10]])
                result["summary_detailed"] = detailed

            # Fallback if no structured extraction worked
            if result["summary_concise"] == "Image analyzed":
                # Use first paragraph as summary
                paragraphs = response.strip().split('\n\n')
                if paragraphs:
                    result["summary_concise"] = paragraphs[0][:200]

        except Exception as e:
            logger.error(f"Error parsing vision response: {e}")
            # Return minimal valid result
            result["summary_concise"] = "Image analyzed"
            result["summary_detailed"] = "Visual analysis completed"

        return result

    def analyze_inline_image(self, attachment_data: Dict[str, Any], email_context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze an inline image from attachment data.

        Args:
            attachment_data: Attachment dictionary from database
            email_context: Email context dictionary

        Returns:
            Analysis results
        """
        # Check if image data is available
        data_base64 = attachment_data.get('data_base64')
        file_path = attachment_data.get('file_path')

        if data_base64:
            return self.analyze_image_base64(data_base64)
        elif file_path and Path(file_path).exists():
            return self.analyze_image_path(file_path)
        else:
            logger.warning("No image data available for analysis")
            return {"error": "No image data available"}

    def perform_ocr_on_image(self, image_path: str) -> Optional[str]:
        """
        Perform OCR on an image file.

        Falls back to LLM vision if Tesseract is not available.

        Args:
            image_path: Path to the image file

        Returns:
            Extracted text or None on error
        """
        try:
            import pytesseract
            from PIL import Image

            img = Image.open(image_path)
            text = pytesseract.image_to_string(img)
            return text.strip() if text.strip() else None

        except ImportError:
            logger.warning("pytesseract not installed, using LLM vision fallback")
            return self._ocr_with_llm(image_path)
        except Exception as e:
            logger.error(f"OCR failed: {e}")
            return self._ocr_with_llm(image_path)

    def _ocr_with_llm(self, image_path: str) -> Optional[str]:
        """Perform OCR using LLM vision as fallback"""
        try:
            result = self.analyze_image_path(image_path)
            return result.get("extracted_text")
        except Exception as e:
            logger.error(f"LLM-based OCR failed: {e}")
            return None


def analyze_image(image_path: str, email_subject: str = None, sender_email: str = None) -> Dict[str, Any]:
    """
    Convenience function to analyze an image.

    Args:
        image_path: Path to the image file
        email_subject: Email subject (context)
        sender_email: Sender email (context)

    Returns:
        Analysis results
    """
    analyzer = VisionAnalyzer()
    return analyzer.analyze_image_path(image_path, email_subject, sender_email)


if __name__ == "__main__":
    import sys

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    if len(sys.argv) < 2:
        print("Usage: python vision_analyzer.py <image_path> [email_subject] [sender_email]")
        sys.exit(1)

    image_path = sys.argv[1]
    email_subject = sys.argv[2] if len(sys.argv) > 2 else None
    sender_email = sys.argv[3] if len(sys.argv) > 3 else None

    print("=" * 60)
    print("Vision Analysis Test")
    print("=" * 60)

    analyzer = VisionAnalyzer()
    result = analyzer.analyze_image_path(image_path, email_subject, sender_email)

    print("\nAnalysis Results:")
    print("-" * 60)
    print(f"Document Type: {result.get('document_type', 'N/A')}")
    print(f"Summary (Concise): {result.get('summary_concise', 'N/A')}")
    print(f"Extracted Text (first 200 chars): {result.get('extracted_text', '')[:200]}...")
    print(f"Key Elements: {result.get('key_elements', [])}")
    print(f"Security Indicators: {result.get('security_indicators', [])}")
    print(f"Confidence: {result.get('confidence', 0)}")
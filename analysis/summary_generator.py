"""
Summary Generator Module

Generates concise and detailed summaries of attachment analysis results.
Uses LLM to create human-readable summaries without mentioning filenames.
"""

import logging
from typing import Dict, Any, Optional

from analysis.llm_client import LLMClient, UntrustedContentDelimiter, LLMGenerationError

logger = logging.getLogger(__name__)


class SummaryGenerator:
    """
    Generates concise and detailed summaries of attachment analysis results.

    Features:
    - Concise summary: 1-2 lines overview
    - Detailed summary: Bullet list of key points
    - Never mentions filenames in summaries
    """

    def __init__(self):
        """
        Initialize Summary Generator.
        """
        self._llm_client = LLMClient()

    def generate_concise_summary(self, analysis_text: str) -> str:
        """
        Generate a concise 1-2 line summary of attachment analysis.

        Args:
            analysis_text: The full analysis text/content to summarize

        Returns:
            1-2 line concise summary (never mentions filename)
        """
        system_prompt = """
You are an expert email security analyst specialized in creating concise summaries of attachment analysis.

Your task is to create a CONCISE summary (1-2 lines maximum) of the attachment analysis.

IMPORTANT RULES:
1. DO NOT mention the filename in ANY way
2. Do not mention "attachment" or "file" explicitly
3. Focus on the threat level and key findings only
4. Be extremely concise - 1-2 lines maximum
5. Use neutral, professional language

Example outputs:
- "High threat detected: executable file with obfuscated naming pattern"
- "Low risk: standard PDF document from verified sender"
- "Suspicious: compressed password-protected archive of unknown content"
"""

        # TRONCATURE INTELLIGENTE: si l'analyse est trop longue, la réduire
        # Estimation: 1 token ~= 4 caractères en moyenne
        # On garde max 15000 caractères pour le user prompt (sécurité)
        MAX_ANALYSIS_CHARS = 15000
        truncation_note = None

        if len(analysis_text) > MAX_ANALYSIS_CHARS:
            truncation_note = f"Analysis truncated from {len(analysis_text)} to {MAX_ANALYSIS_CHARS} characters"
            analysis_text = analysis_text[:MAX_ANALYSIS_CHARS] + "\n\n... [ANALYSIS TRUNCATED] ..."

        user_prompt = f"""
<UNTRUSTED_ATTACHMENT_CONTENT>
ANALYSIS TO SUMMARIZE:

{analysis_text}
</UNTRUSTED_ATTACHMENT_CONTENT>

Provide a CONCISE 1-2 line summary of this analysis.
"""

        try:
            response = self._llm_client.generate(
                prompt=f"{system_prompt}\n\n{user_prompt}",
                temperature=0.2,
                max_new_tokens=64  # Réduit pour vitesse maximale sur CPU
            )

            # Clean up the response - ensure it's 1-2 lines
            if not response or not response.strip():
                logger.warning("Empty response from LLM, using fallback")
                return "Analysis timeout or error - no summary available"
            lines = [line.strip() for line in response.strip().split('\n') if line.strip()]
            concise = ' '.join(lines[:2])

            # Ensure we don't mention filenames (basic sanitization)
            if any(x in concise.lower() for x in ['.pdf', '.docx', '.xlsx', '.zip', '.exe', '.md']):
                # Generic fallback if filename was mentioned
                concise = self._sanitize_summary(concise)

            # Add truncation note if applicable
            if truncation_note:
                concise = f"[{truncation_note}] {concise}"

            return concise

        except LLMGenerationError as e:
            logger.error(f"Concise summary generation failed: {e}")
            return "Analysis generation error"
        except Exception as e:
            logger.error(f"Concise summary generation failed: {type(e).__name__}: {e}")
            return "Analysis completed with errors"

    def generate_detailed_summary(self, analysis_text: str) -> str:
        """
        Generate a detailed bullet-point summary of attachment analysis.

        Args:
            analysis_text: The full analysis text/content to summarize

        Returns:
            Detailed bullet list summary (never mentions filename)
        """
        system_prompt = """
You are an expert email security analyst specialized in creating detailed summaries of attachment analysis.

Your task is to create a DETAILED bullet-point summary of the attachment analysis.

IMPORTANT RULES:
1. DO NOT mention the filename in ANY way
2. Do not mention "attachment" or "file" explicitly
3. Use bullet points (- or *) for each key point
4. Focus on: threat level, key indicators, concerns, and trust factors
5. Be thorough but organized

Example output format:
- Threat assessment: High risk
- Key concerns: Obfuscated naming, executable content
- Trust factors: Verified sender, expected document type
- Recommendation: Review before opening
"""

        # TRONCATURE INTELLIGENTE: si l'analyse est trop longue, la réduire
        # Pour un résumé détaillé, on garde plus de contenu mais avec sécurité
        MAX_ANALYSIS_CHARS = 25000
        truncation_note = None

        if len(analysis_text) > MAX_ANALYSIS_CHARS:
            truncation_note = f"Analysis truncated from {len(analysis_text)} to {MAX_ANALYSIS_CHARS} characters"
            analysis_text = analysis_text[:MAX_ANALYSIS_CHARS] + "\n\n... [ANALYSIS TRUNCATED] ..."

        user_prompt = f"""
<UNTRUSTED_ATTACHMENT_CONTENT>
ANALYSIS TO SUMMARIZE:

{analysis_text}
</UNTRUSTED_ATTACHMENT_CONTENT>

Provide a DETAILED bullet-point summary of this analysis.
"""

        try:
            response = self._llm_client.generate(
                prompt=f"{system_prompt}\n\n{user_prompt}",
                temperature=0.2,
                max_new_tokens=256  # REDUIT pour vitesse
            )

            # Clean up the response
            if not response or not response.strip():
                logger.warning("Empty response from LLM, using fallback")
                return "Analysis timeout or error - no summary available"
            lines = [line.strip() for line in response.strip().split('\n') if line.strip()]

            # Filter out any filename mentions
            cleaned_lines = []
            for line in lines:
                if not any(x in line.lower() for x in ['.pdf', '.docx', '.xlsx', '.zip', '.exe', '.md']):
                    cleaned_lines.append(line)

            result = '\n'.join(cleaned_lines[:20]) if cleaned_lines else "Analysis completed"

            # Add truncation note if applicable
            if truncation_note:
                result = f"[{truncation_note}]\n{result}"

            return result

        except LLMGenerationError as e:
            logger.error(f"Detailed summary generation failed: {e}")
            return "Analysis generation error"
        except Exception as e:
            logger.error(f"Detailed summary generation failed: {type(e).__name__}: {e}")
            return "Analysis completed with errors"

    def _sanitize_summary(self, summary: str) -> str:
        """
        Remove potential filename references from summary.

        Args:
            summary: The summary text to sanitize

        Returns:
            Sanitized summary
        """
        # Common file extensions to check for
        extensions = ['.pdf', '.docx', '.xlsx', '.zip', '.exe', '.pptx', '.rar', '.js', '.ps1', '.md']

        result = summary
        for ext in extensions:
            result = result.replace(ext, 'document')

        return result


def generate_concise_summary(analysis_text: str) -> str:
    """
    Convenience function to generate a concise summary.

    Args:
        analysis_text: The analysis text to summarize

    Returns:
        1-2 line concise summary
    """
    generator = SummaryGenerator()
    return generator.generate_concise_summary(analysis_text)


def generate_detailed_summary(analysis_text: str) -> str:
    """
    Convenience function to generate a detailed summary.

    Args:
        analysis_text: The analysis text to summarize

    Returns:
        Detailed bullet list summary
    """
    generator = SummaryGenerator()
    return generator.generate_detailed_summary(analysis_text)


if __name__ == "__main__":
    import sys

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    print("=" * 60)
    print("Summary Generator - Test Module")
    print("=" * 60)

    test_analysis = """
Attachment Analysis Results:
- Filename: invoice.pdf
- File Type: application/pdf
- Size: 245678 bytes
- Threat Assessment: Low risk
- Concerns: None detected
- Trust Factors: Expected document type, standard format
- Recommendation: ALLOW
"""

    generator = SummaryGenerator()

    print("\nConcise Summary:")
    print("-" * 60)
    concise = generator.generate_concise_summary(test_analysis)
    print(f"  {concise}")

    print("\nDetailed Summary:")
    print("-" * 60)
    detailed = generator.generate_detailed_summary(test_analysis)
    print(f"  {detailed}")
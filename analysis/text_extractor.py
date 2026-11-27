"""
Text Extractor Module

Extracts text from various document formats:
- PDF (via pdfplumber or PyMuPDF)
- DOCX (via python-docx)
- PPTX (via python-pptx)
- MD (Markdown, via markdown library or raw text)
- TXT (direct UTF-8 reading)

Returns extracted text or None on error.
"""

import logging
from typing import Optional
from pathlib import Path

logger = logging.getLogger(__name__)


class TextExtractor:
    """
    Extracts text content from various document formats.

    Supported formats:
        - PDF (via pdfplumber or PyMuPDF)
        - DOCX (via python-docx)
        - PPTX (via python-pptx)
        - MD (Markdown)
        - TXT (plain text)

    Usage:
        extractor = TextExtractor()
        text = extractor.extract_from_file("invoice.pdf")
    """

    def __init__(self):
        self._cache = {}

    def extract_from_file(self, file_path: str, content_type: str = None) -> Optional[str]:
        """
        Extract text from a file based on its type.

        Args:
            file_path: Path to the file
            content_type: MIME type (optional, auto-detected if not provided)

        Returns:
            Extracted text or None on error
        """
        file_path = Path(file_path)

        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            return None

        # Detect content type if not provided
        if content_type is None:
            content_type = self._detect_content_type(file_path)

        # Extract based on content type
        if content_type.startswith('application/pdf'):
            return self.extract_from_pdf(str(file_path))
        elif content_type == 'application/vnd.openxmlformats-officedocument.wordprocessingml.document':
            return self.extract_from_docx(str(file_path))
        elif content_type == 'application/vnd.openxmlformats-officedocument.presentationml.presentation':
            return self.extract_from_pptx(str(file_path))
        elif content_type == 'text/markdown' or file_path.suffix.lower() == '.md':
            return self.extract_from_md(str(file_path))
        elif content_type.startswith('text/') or file_path.suffix.lower() == '.txt':
            return self.extract_from_txt(str(file_path))
        else:
            # Unknown format
            logger.warning(f"Unknown content type for text extraction: {content_type}")
            return None

    def extract_from_pdf(self, file_path: str) -> Optional[str]:
        """
        Extract text from a PDF file using pdfplumber.

        Falls back to PyMuPDF if pdfplumber is not available.

        Args:
            file_path: Path to the PDF file

        Returns:
            Extracted text or None on error
        """
        try:
            import pdfplumber

            text_parts = []
            with pdfplumber.open(file_path) as pdf:
                for page_num, page in enumerate(pdf.pages, 1):
                    page_text = page.extract_text()
                    if page_text:
                        text_parts.append(f"[Page {page_num}]\n{page_text}")

            if text_parts:
                return "\n\n".join(text_parts)

            # If no text extracted, the PDF might be scanned
            logger.warning(f"PDF {file_path} has no extractable text - may be scanned")
            return None

        except ImportError:
            logger.warning("pdfplumber not installed, trying PyMuPDF")
            return self._extract_from_pdf_pymupdf(file_path)
        except Exception as e:
            logger.error(f"PDF text extraction failed for {file_path}: {e}")
            return None

    def _extract_from_pdf_pymupdf(self, file_path: str) -> Optional[str]:
        """Extract text using PyMuPDF as fallback"""
        try:
            import fitz  # PyMuPDF

            text_parts = []
            with fitz.open(file_path) as doc:
                for page_num, page in enumerate(doc, 1):
                    page_text = page.get_text()
                    if page_text:
                        text_parts.append(f"[Page {page_num}]\n{page_text}")

            if text_parts:
                return "\n\n".join(text_parts)

            return None

        except ImportError:
            logger.error("PyMuPDF not installed either")
            return None
        except Exception as e:
            logger.error(f"PyMuPDF extraction failed: {e}")
            return None

    def extract_from_docx(self, file_path: str) -> Optional[str]:
        """
        Extract text from a DOCX file.

        Args:
            file_path: Path to the DOCX file

        Returns:
            Extracted text or None on error
        """
        try:
            from docx import Document

            doc = Document(file_path)
            paragraphs = []

            for para in doc.paragraphs:
                if para.text.strip():
                    paragraphs.append(para.text.strip())

            # Also extract tables
            tables_text = []
            for table in doc.tables:
                table_lines = []
                for row in table.rows:
                    row_text = []
                    for cell in row.cells:
                        if cell.text.strip():
                            row_text.append(cell.text.strip())
                    if row_text:
                        table_lines.append(" | ".join(row_text))
                if table_lines:
                    tables_text.append("\n".join(table_lines))

            all_text = "\n\n".join(paragraphs)
            if tables_text:
                all_text += "\n\n[TABLES]\n" + "\n\n".join(tables_text)

            return all_text if all_text else None

        except ImportError:
            logger.error("python-docx not installed")
            return None
        except Exception as e:
            logger.error(f"DOCX text extraction failed for {file_path}: {e}")
            return None

    def extract_from_pptx(self, file_path: str) -> Optional[str]:
        """
        Extract text from a PPTX file.

        Args:
            file_path: Path to the PPTX file

        Returns:
            Extracted text or None on error
        """
        try:
            from pptx import Presentation

            text_parts = []
            prs = Presentation(file_path)

            for slide_num, slide in enumerate(prs.slides, 1):
                slide_text = []
                for shape in slide.shapes:
                    if hasattr(shape, "text") and shape.text.strip():
                        slide_text.append(shape.text.strip())

                if slide_text:
                    text_parts.append(f"[Slide {slide_num}]\n" + "\n".join(slide_text))

            return "\n\n".join(text_parts) if text_parts else None

        except ImportError:
            logger.error("python-pptx not installed")
            return None
        except Exception as e:
            logger.error(f"PPTX text extraction failed for {file_path}: {e}")
            return None

    def extract_from_txt(self, file_path: str) -> Optional[str]:
        """
        Extract text from a plain text file.

        Args:
            file_path: Path to the text file

        Returns:
            Extracted text or None on error
        """
        try:
            # Try UTF-8 first
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    return f.read()
            except UnicodeDecodeError:
                # Fallback to latin-1
                with open(file_path, 'r', encoding='latin-1') as f:
                    return f.read()

        except Exception as e:
            logger.error(f"TXT file reading failed for {file_path}: {e}")
            return None

    def extract_from_md(self, file_path: str) -> Optional[str]:
        """
        Extract text from a Markdown file, stripping markdown syntax.

        Args:
            file_path: Path to the Markdown file

        Returns:
            Extracted plain text or None on error
        """
        try:
            # Try UTF-8 first
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    md_content = f.read()
            except UnicodeDecodeError:
                # Fallback to latin-1
                with open(file_path, 'r', encoding='latin-1') as f:
                    md_content = f.read()

            # Try to use markdown library to convert to plain text
            try:
                import markdown
                # Convert markdown to HTML then extract text
                html = markdown.markdown(md_content, output_format='html5')
                # Simple text extraction from HTML
                import re
                # Remove HTML tags
                text = re.sub(r'<[^>]+>', ' ', html)
                # Clean up whitespace
                text = re.sub(r'\s+', ' ', text).strip()
                return text
            except ImportError:
                logger.warning("markdown library not installed, returning raw markdown")
                # Return raw markdown content without HTML conversion
                return md_content

        except Exception as e:
            logger.error(f"Markdown file reading failed for {file_path}: {e}")
            return None

    def _detect_content_type(self, file_path: Path) -> str:
        """Detect content type based on file extension.

        Supported extensions:
            .pdf -> application/pdf
            .docx -> application/vnd.openxmlformats-officedocument.wordprocessingml.document
            .pptx -> application/vnd.openxmlformats-officedocument.presentationml.presentation
            .md -> text/markdown
            .txt -> text/plain
            .doc -> application/msword
            .xls -> application/vnd.ms-excel
            .xlsx -> application/vnd.openxmlformats-officedocument.spreadsheetml.sheet

        Returns:
            MIME type string, or 'application/octet-stream' if unknown
        """
        suffix = file_path.suffix.lower()

        mapping = {
            '.pdf': 'application/pdf',
            '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
            '.md': 'text/markdown',
            '.txt': 'text/plain',
            '.doc': 'application/msword',
            '.xls': 'application/vnd.ms-excel',
            '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        }

        return mapping.get(suffix, 'application/octet-stream')

    def clear_cache(self):
        """Clear the extraction cache"""
        self._cache.clear()


def extract_text_from_file(file_path: str, content_type: str = None) -> Optional[str]:
    """
    Convenience function to extract text from a file.

    Args:
        file_path: Path to the file
        content_type: MIME type (optional)

    Returns:
        Extracted text or None on error
    """
    extractor = TextExtractor()
    return extractor.extract_from_file(file_path, content_type)


if __name__ == "__main__":
    import sys

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    if len(sys.argv) < 2:
        print("Usage: python text_extractor.py <file_path>")
        sys.exit(1)

    file_path = sys.argv[1]
    extractor = TextExtractor()

    print("=" * 60)
    print("Text Extraction Test")
    print("=" * 60)

    text = extractor.extract_from_file(file_path)

    if text:
        print(f"\nExtracted text from {file_path}:")
        print("-" * 60)
        print(text[:1000])  # Print first 1000 chars
        if len(text) > 1000:
            print(f"... [truncated, total {len(text)} chars]")
    else:
        print(f"\nFailed to extract text from {file_path}")
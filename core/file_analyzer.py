
import csv
import io
import os
import logging

from pypdf import PdfReader
from docx import Document
from PIL import Image

logger = logging.getLogger(__name__)


class FileAnalyzer:
    """Extract and validate content from uploaded files."""

    def __init__(self, max_text_chars=100000):
        self.max_text_chars = max_text_chars

    def extract_text(self, file_storage, filename):
        extension = os.path.splitext(filename)[1].lower()

        try:
            file_storage.stream.seek(0)

            if extension == ".pdf":
                text = self._extract_pdf(file_storage)

            elif extension == ".docx":
                text = self._extract_docx(file_storage)

            elif extension == ".txt":
                text = self._extract_txt(file_storage)

            elif extension == ".csv":
                text = self._extract_csv(file_storage)

            elif extension in {".png", ".jpg", ".jpeg"}:
                return {
                    "success": True,
                    "filename": filename,
                    "file_type": extension[1:],
                    "extracted_text": "",
                    "message": "Image validated. OCR and image security analysis are not yet enabled."
                }

            else:
                return {
                    "success": False,
                    "error": "Unsupported file format."
                }

            text = text.strip()

            if not text:
                return {
                    "success": False,
                    "error": "No readable text was found in the uploaded file."
                }

            truncated = len(text) > self.max_text_chars
            text = text[:self.max_text_chars]

            return {
                "success": True,
                "filename": filename,
                "file_type": extension[1:],
                "extracted_text": text,
                "character_count": len(text),
                "truncated": truncated,
                "message": "File content extracted successfully."
            }

        except Exception as exc:
            logger.exception("File extraction failed: %s", filename)

            return {
                "success": False,
                "error": f"Unable to process uploaded file: {type(exc).__name__}"
            }

    def _extract_pdf(self, file_storage):
        reader = PdfReader(file_storage.stream)

        if reader.is_encrypted:
            raise ValueError("Encrypted PDF files are not supported.")

        pages = []

        for page in reader.pages:
            content = page.extract_text() or ""
            pages.append(content)

            if sum(len(p) for p in pages) > self.max_text_chars:
                break

        return "\n".join(pages)

    def _extract_docx(self, file_storage):
        document = Document(file_storage.stream)

        paragraphs = [
            paragraph.text
            for paragraph in document.paragraphs
        ]

        for table in document.tables:
            for row in table.rows:
                paragraphs.append(
                    " | ".join(cell.text for cell in row.cells)
                )

        return "\n".join(paragraphs)

    def _extract_txt(self, file_storage):
        raw = file_storage.read()

        return raw.decode("utf-8-sig", errors="replace")

    def _extract_csv(self, file_storage):
        raw = file_storage.read()
        content = raw.decode("utf-8-sig", errors="replace")

        reader = csv.reader(io.StringIO(content))

        rows = []

        for row in reader:
            rows.append(" | ".join(row))

            if sum(len(item) for item in rows) > self.max_text_chars:
                break

        return "\n".join(rows)

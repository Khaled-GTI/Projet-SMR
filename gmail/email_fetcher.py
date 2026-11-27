"""
Email Fetcher Module
Handles fetching and processing new emails from Gmail
"""
import logging
import os
from datetime import datetime
from sqlalchemy.orm import Session
from typing import List, Optional
from gmail.gmail_client import GmailClient
from database.connection import SessionLocal, Base
from database.models import Email, Attachment, Url

logger = logging.getLogger(__name__)

# Configuration for attachment storage
ATTACHMENT_DOWNLOAD_DIR = "data/attachments"


class EmailFetcher:
    """Fetches and processes emails from Gmail"""

    def __init__(self):
        self.gmail_client = GmailClient()
        self.db_session: Session = None

    def __enter__(self):
        self.db_session = SessionLocal()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.db_session:
            self.db_session.close()

    def fetch_last_unread_email(self) -> Optional['Email']:
        """
        Fetch only the LAST unread email from Gmail.
        Marks the email as read after fetching.
        Returns the email record if found, None otherwise.
        """
        return self.fetch_last_email(only_unread=True)


    def fetch_last_email(self, only_unread: bool = True) -> Optional['Email']:
        """
        Fetch the LAST email received from Gmail (most recent by date).
        Can fetch either unread only or all emails.

        Args:
            only_unread: If True, only fetch unread emails. If False, fetch the most recent email regardless of read status.

        Returns:
            Email record if found, None otherwise.
        """
        if only_unread:
            logger.info("Fetching the last unread email...")
            query = 'is:unread in:inbox'
        else:
            logger.info("Fetching the last email (read or unread)...")
            query = 'in:inbox'

        # Get messages from Gmail API
        # sort:received is NOT supported by Gmail API, so we get messages
        # and sort manually by internalDate.
        messages = self.gmail_client.list_messages(
            query=query,
            max_results=10  # Get more to sort by date locally
        )

        # Sort by date (most recent first) since Gmail API doesn't support sorting
        if messages:
            messages = self.gmail_client.sort_messages_by_date(messages, descending=True)

        if not messages:
            status = "unread" if only_unread else "emails"
            logger.info(f"No {status} found.")
            return None

        logger.info(f"Found {len(messages)} email(s)...")

        # Process the message (there's only one since max_results=1)
        try:
            msg = messages[0]
            message = self.gmail_client.get_message(msg['id'], 'full')
            details = self.gmail_client.get_message_details(message)

            # Check if email already exists in database
            existing = self.db_session.query(Email).filter_by(
                gmail_message_id=details['id']
            ).first()

            if not existing:
                # New email - create record
                email_record = Email(
                    gmail_thread_id=details.get('thread_id'),
                    gmail_message_id=details['id'],
                    sender_email=details['sender_email'],
                    sender_name=details['sender_name'],
                    subject=details['subject'],
                    body=details['body'],
                    body_html=details['body_html'],
                    received_at=self._parse_date(details['date']),
                    labels=details['labels'],
                    status='NEW'
                )
                self.db_session.add(email_record)
                self.db_session.commit()
                logger.info(f"Saved new email to database: {details['subject']}")

                # Extract URLs from email content
                self._extract_urls(email_record.id, details['body'], details['body_html'])

                # Extract and download attachments
                self._extract_attachments(message, email_record.id)

                # Mark email as read in Gmail
                self.gmail_client.mark_as_read(details['id'])
                logger.info(f"Email processed and marked as read: {details['subject']}")

                return email_record
            else:
                # Email already exists in DB - just mark as read if needed
                # This handles the case where an email is still marked as unread in Gmail
                logger.info(f"Email already in database: {details['subject']}")

                # Mark as read in Gmail so it doesn't show up next time
                self.gmail_client.mark_as_read(details['id'])
                logger.info(f"Marked existing email as read in Gmail: {details['subject']}")

                # Return the existing email record so caller can process it
                return existing

        except Exception as e:
            logger.error(f"Error processing message: {str(e)}")
            self.db_session.rollback()
            return None

        # Should not reach here - if we have messages, we process them
        # But just in case, log and return None
        return None


    def fetch_most_recent_email(self) -> Optional['Email']:
        """
        Fetch the MOST RECENT email received from Gmail, regardless of read status.
        This will ALWAYS get the latest email even if it was already read.

        Returns:
            Email record if found, None otherwise.
        """
        return self.fetch_last_email(only_unread=False)


    def _extract_urls(self, email_id: int, text_body: str, html_body: str) -> list:
        """
        Extract all URLs from email text and HTML content
        Store them in the database, avoiding duplicates
        """
        import re
        from urllib.parse import urlparse

        url_pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'
        urls = []

        if text_body:
            urls.extend(re.findall(url_pattern, text_body))
        if html_body:
            urls.extend(re.findall(url_pattern, html_body))

        # Remove duplicates while preserving order
        seen = set()
        unique_urls = []
        for url in urls:
            url_normalized = self._normalize_url(url)
            if url_normalized not in seen:
                seen.add(url_normalized)
                unique_urls.append(url)

        # Store unique URLs in database
        stored_urls = []
        for url in unique_urls:
            try:
                url_hash = self._compute_url_hash(url)
                existing = self.db_session.query(Url).filter_by(
                    url_hash=url_hash,
                    email_id=email_id
                ).first()

                if not existing:
                    url_obj = Url(
                        email_id=email_id,
                        url=url,
                        url_hash=url_hash
                    )
                    self.db_session.add(url_obj)
                    stored_urls.append(url_obj)
            except Exception as e:
                logger.error(f"Error storing URL {url}: {str(e)}")

        if stored_urls:
            self.db_session.commit()
            logger.info(f"Extracted and stored {len(stored_urls)} unique URLs from email")

        return stored_urls

    def _normalize_url(self, url: str) -> str:
        """Normalize URL for deduplication"""
        from urllib.parse import urlparse, urlunparse

        try:
            parsed = urlparse(url)
            # Remove fragment, normalize scheme and netloc
            normalized = urlunparse((
                parsed.scheme.lower(),
                parsed.netloc.lower(),
                parsed.path.rstrip('/') or '/',
                parsed.params,
                parsed.query,
                ''  # Remove fragment
            ))
            return normalized
        except Exception:
            return url

    def _compute_url_hash(self, url: str) -> str:
        """Compute SHA256 hash of URL"""
        import hashlib
        return hashlib.sha256(url.encode('utf-8')).hexdigest()

    def _extract_attachments(self, message: dict, email_id: int) -> list:
        """
        Extract and save attachment information, including inline images.
        Handles both:
        1. Attachments with attachmentId (stored separately, need API call)
        2. Attachments with data in body (inline/embedded, already in message)

        FIX: Only create attachment records when there is actual content available.
        Previously, attachments were created even when no data was present,
        resulting in orphaned records with is_downloaded=False and size=0.
        """
        payload = message.get('payload', {})
        attachments = []
        attachment_dir = self._ensure_attachment_directory()

        def process_part(part: dict, parent_cid: str = None):
            """Process a MIME part and extract attachments"""
            filename = part.get('filename')
            content_id = part.get('contentId')
            content_type = part.get('mimeType', 'application/octet-stream')
            body = part.get('body') or {}  # Handle None body

            # Handle inline images (embedded in HTML)
            is_inline = content_id is not None
            cid = content_id or parent_cid

            # Extract attachment metadata from body
            attachment_id = body.get('attachmentId')
            data = body.get('data')
            size = body.get('size', 0)

            # Check if this is an attachment (has filename or is inline)
            # We need to handle attachments that have content somewhere
            has_attachment_data = (
                attachment_id is not None or
                data is not None
            )

            # FIX: Only process if there's actual content available
            # Previously: if filename or is_inline:
            # This would create attachments even without content, leading to
            # records with is_downloaded=False and size=0
            if not has_attachment_data:
                # No attachmentId and no data available - skip this part
                if filename or is_inline:
                    logger.warning(
                        f"Skipping attachment {filename or 'inline'} - "
                        f"no content available. Is inline: {is_inline}, "
                        f"Has body: {'body' in part}, "
                        f"Body keys: {list(body.keys()) if body else 'empty'}"
                    )
                return

            # Process only if there's a filename or it's an inline attachment
            if filename or is_inline:
                attachment = Attachment(
                    email_id=email_id,
                    filename=filename or f"inline_{cid or 'unknown'}",
                    content_type=content_type,
                    size_bytes=int(size) if size else 0,
                    content_id=cid,
                    is_inline=is_inline,
                    download_url=f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{message['id']}/attachments/{attachment_id}" if attachment_id else None
                )
                self.db_session.add(attachment)
                self.db_session.flush()  # Get the ID

                # Download the attachment content
                # Case 1: Has attachmentId - fetch from Gmail API
                # Case 2: Has data in body - already included in message, decode it
                downloaded = False
                if attachment_id:
                    # Fetch from API using attachmentId
                    try:
                        self._download_attachment(
                            message['id'],
                            attachment_id,
                            attachment.id,
                            content_type
                        )
                        attachment.is_downloaded = True
                        attachment.downloaded_at = datetime.utcnow()
                        downloaded = True
                    except Exception as e:
                        logger.error(f"Error downloading attachment {filename} (attachmentId: {attachment_id}): {str(e)}")
                        attachment.download_error = str(e)
                elif data:
                    # Content is directly in body.data (base64url encoded)
                    # This is common for inline images and small attachments
                    try:
                        self._save_attachment_from_data(
                            data,
                            attachment.id,
                            content_type,
                            filename or f"inline_{cid or 'unknown'}"
                        )
                        # Use actual decoded size, not base64 encoded size
                        attachment.is_downloaded = True
                        attachment.downloaded_at = datetime.utcnow()
                        # Get the actual size from the decoded data
                        import base64
                        decoded_data = base64.urlsafe_b64decode(data)
                        attachment.size_bytes = len(decoded_data)
                        downloaded = True
                    except Exception as e:
                        logger.error(f"Error saving attachment from data {filename}: {str(e)}")
                        attachment.download_error = str(e)

                attachments.append(attachment)

            # Recursively process nested parts (for multipart content)
            if 'parts' in part:
                for sub_part in part['parts']:
                    process_part(sub_part, cid)

        # Process all parts in the payload
        if 'parts' in payload:
            for part in payload['parts']:
                process_part(part)
        elif 'body' in payload:
            # Handle simple message with body but no parts
            body = payload['body']

            # Check if body contains attachment data
            has_attachment_id = 'attachmentId' in body
            has_body_data = body.get('data') is not None

            if has_attachment_id:
                attachment = Attachment(
                    email_id=email_id,
                    filename="unknown",
                    content_type=payload.get('mimeType', 'application/octet-stream'),
                    size_bytes=int(body.get('size', 0)),
                    download_url=f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{message['id']}/attachments/{body['attachmentId']}"
                )
                self.db_session.add(attachment)
                self.db_session.flush()

                try:
                    self._download_attachment(
                        message['id'],
                        body['attachmentId'],
                        attachment.id,
                        payload.get('mimeType', 'application/octet-stream')
                    )
                    attachment.is_downloaded = True
                    attachment.downloaded_at = datetime.utcnow()
                    attachments.append(attachment)
                except Exception as e:
                    logger.error(f"Error downloading attachment: {str(e)}")
                    attachment.download_error = str(e)
            elif has_body_data:
                # Simple message with inline content in body.data
                filename = "attachment.bin"
                content_type = payload.get('mimeType', 'application/octet-stream')

                attachment = Attachment(
                    email_id=email_id,
                    filename=filename,
                    content_type=content_type,
                    size_bytes=int(body.get('size', 0)),
                    content_id=None,
                    is_inline=False,
                    download_url=None
                )
                self.db_session.add(attachment)
                self.db_session.flush()

                try:
                    self._save_attachment_from_data(
                        body['data'],
                        attachment.id,
                        content_type,
                        filename
                    )
                    attachment.is_downloaded = True
                    attachment.downloaded_at = datetime.utcnow()
                    # Get actual decoded size
                    import base64
                    decoded_data = base64.urlsafe_b64decode(body['data'])
                    attachment.size_bytes = len(decoded_data)
                    attachments.append(attachment)
                except Exception as e:
                    logger.error(f"Error saving attachment from data: {str(e)}")
                    attachment.download_error = str(e)

        if attachments:
            self.db_session.commit()
            logger.info(f"Extracted and stored {len(attachments)} attachment(s)")

        return attachments

    def _extract_cid_references(self, html_body: str) -> List[str]:
        """Extract CID (Content-ID) references from HTML body for inline images"""
        if not html_body:
            return []

        import re
        # Match cid: references in img tags
        cid_pattern = r'cid:([^\s"\']+)'
        return re.findall(cid_pattern, html_body)

    def _ensure_attachment_directory(self) -> str:
        """Ensure attachment download directory exists"""
        if not os.path.exists(ATTACHMENT_DOWNLOAD_DIR):
            os.makedirs(ATTACHMENT_DOWNLOAD_DIR, exist_ok=True)
        return ATTACHMENT_DOWNLOAD_DIR

    def _download_attachment(self, message_id: str, attachment_id: str, attachment_db_id: int, content_type: str, max_retries: int = 5) -> str:
        """
        Download attachment content from Gmail API and store it
        Returns the local file path or 'database'
        """
        import base64
        import hashlib
        import time
        from google.auth.transport.requests import Request
        from googleapiclient.errors import HttpError
        from datetime import datetime

        service = self.gmail_client.get_service()

        for attempt in range(max_retries):
            try:
                # Get attachment from Gmail API
                attachment = service.users().messages().attachments().get(
                    userId='me',
                    messageId=message_id,
                    id=attachment_id
                ).execute()

                data = attachment.get('data', '')
                decoded_data = base64.urlsafe_b64decode(data)

                return self._save_attachment_content(decoded_data, attachment_db_id, content_type)

            except HttpError as e:
                if e.resp.status in [500, 503] and attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                raise
            except Exception as e:
                # Catch other network errors and retry
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                raise

    def _save_attachment_from_data(self, data: str, attachment_db_id: int, content_type: str, filename: str) -> str:
        """
        Save attachment content from base64url-encoded data in message body
        Returns the storage location ('database' or file path)
        """
        import base64
        import hashlib

        # Decode the base64url data
        decoded_data = base64.urlsafe_b64decode(data)

        return self._save_attachment_content(decoded_data, attachment_db_id, content_type, filename)

    def _save_attachment_content(self, decoded_data: bytes, attachment_db_id: int, content_type: str, filename: str = None) -> str:
        """
        Save attachment content to either database or filesystem
        Returns the storage location ('database' or file path)
        """
        import base64
        import hashlib
        from datetime import datetime

        # Calculate hash for deduplication
        content_hash = hashlib.md5(decoded_data).hexdigest()

        # Determine storage strategy based on size
        size = len(decoded_data)
        max_db_size = 1000000  # 1MB - store in database as base64

        if size <= max_db_size:
            # Store in database as base64
            self.db_session.query(Attachment).filter_by(id=attachment_db_id).update({
                'data_base64': base64.b64encode(decoded_data).decode('utf-8'),
                'local_path': None,
                'file_path': None,
                'size_bytes': size
            })
            self.db_session.commit()
            logger.debug(f"Stored attachment in database (size: {size} bytes)")
            return 'database'
        else:
            # Store in file system
            file_ext = content_type.split('/')[-1] or 'bin'
            if filename:
                # Use filename if available, sanitize it
                safe_filename = filename.replace('/', '_').replace('\\', '_')
                file_path = os.path.join(ATTACHMENT_DOWNLOAD_DIR, f"attachment_{attachment_db_id}_{content_hash[:8]}.{file_ext}")
            else:
                file_path = os.path.join(ATTACHMENT_DOWNLOAD_DIR, f"attachment_{attachment_db_id}_{content_hash[:8]}.{file_ext}")

            os.makedirs(ATTACHMENT_DOWNLOAD_DIR, exist_ok=True)
            with open(file_path, 'wb') as f:
                f.write(decoded_data)

            self.db_session.query(Attachment).filter_by(id=attachment_db_id).update({
                'file_path': file_path,
                'local_path': file_path,
                'size_bytes': size
            })
            self.db_session.commit()
            logger.debug(f"Stored attachment in file system: {file_path}")

            return file_path

    def _parse_date(self, date_str: str) -> datetime:
        """Parse Gmail date format to datetime"""
        if not date_str:
            return datetime.utcnow()

        # Try common formats
        formats = [
            "%a, %d %b %Y %H:%M:%S %z",
            "%a, %d %b %Y %H:%M:%S %Z",
            "%d %b %Y %H:%M:%S %z",
        ]

        for fmt in formats:
            try:
                return datetime.strptime(date_str, fmt)
            except ValueError:
                continue

        return datetime.utcnow()


def fetch_last_unread_email() -> Optional['Email']:
    """Convenience function to fetch the last unread email"""
    with EmailFetcher() as fetcher:
        return fetcher.fetch_last_unread_email()


def fetch_most_recent_email() -> Optional['Email']:
    """Convenience function to fetch the most recent email (read or unread)"""
    with EmailFetcher() as fetcher:
        return fetcher.fetch_most_recent_email()


if __name__ == "__main__":
    # Initialize logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    print("=" * 60)
    print("Email Fetcher - Test Module")
    print("=" * 60)

    # Initialize database
    from database.connection import init_db
    init_db()
    print("Database initialized.")

    # Fetch emails
    print("\nFetching emails...")
    emails = [fetch_last_unread_email()]

    print(f"\nProcessed {len(emails)} new email(s):")
    for email in emails:
        print(f"  - {email.subject} from {email.sender_email}")
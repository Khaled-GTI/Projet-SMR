"""
Gmail API Client Module
Handles authentication and communication with Gmail API
"""
import logging
import os
import pickle
import socket
import time
import urllib.request
from datetime import datetime
from google.auth.transport.requests import Request
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from config.settings import settings

logger = logging.getLogger(__name__)

# Increase timeout for slow connections
socket.setdefaulttimeout(60)

# Disable proxy for OAuth flow to avoid proxy connection issues
# Set NO_PROXY for Google APIs to bypass corporate proxy
os.environ['NO_PROXY'] = 'localhost,127.0.0.1,*.googleapis.com,*.google.com'


class GmailClient:
    """Client for Gmail API integration"""

    def __init__(self):
        self.credentials = None
        self.service = None
        self.token_path = settings.GMAIL_TOKEN_PATH
        self.client_secret_path = settings.GMAIL_CLIENT_SECRET_PATH

    def authenticate(self) -> None:
        """
        Authenticate with Gmail API using OAuth 2.0
        Handles token refresh automatically
        """
        # Load credentials if exists
        if os.path.exists(self.token_path):
            with open(self.token_path, 'rb') as token:
                self.credentials = pickle.load(token)

        # If no valid credentials, run OAuth flow
        if not self.credentials or not self.credentials.valid:
            if self.credentials and self.credentials.expired and self.credentials.refresh_token:
                self.credentials.refresh(Request())
            else:
                self._run_oauth_flow()

            # Save credentials for next run
            with open(self.token_path, 'wb') as token:
                pickle.dump(self.credentials, token)

        # Build Gmail service
        self.service = build('gmail', 'v1', credentials=self.credentials)

    def _run_oauth_flow(self) -> None:
        """Run the OAuth 2.0 flow for initial authentication"""
        flow = InstalledAppFlow.from_client_secrets_file(
            self.client_secret_path,
            settings.GMAIL_SCOPES
        )

        print("=" * 60)
        print("Gmail API Authentication Required")
        print("=" * 60)
        print("Your browser will open to select your Google account.")
        print("Please sign in and allow access to Gmail API.")
        print("=" * 60)

        # Disable proxy for OAuth flow to avoid corporate proxy issues
        # Create a custom opener that bypasses proxy for localhost
        proxy_handler = urllib.request.ProxyHandler({})
        opener = urllib.request.build_opener(proxy_handler)
        urllib.request.install_opener(opener)

        # Run local server flow
        self.credentials = flow.run_local_server(
            port=8080,
            open_browser=True,
            authorization_prompt_message="Please visit this URL to authorize this application:",
            success_message_message="The auth flow is complete; you may close this window."
        )

    def get_service(self):
        """Get authenticated Gmail service"""
        if not self.service:
            self.authenticate()
        return self.service

    def list_messages(self, query: str = None, max_results: int = 10, max_retries: int = 3):
        """
        List messages matching the query
        Default: list unread messages in inbox
        """
        service = self.get_service()
        results = None

        for attempt in range(max_retries):
            try:
                results = service.users().messages().list(
                    userId='me',
                    q=query or 'is:unread in:inbox',
                    maxResults=max_results
                ).execute()
                break
            except HttpError as e:
                if e.resp.status in [500, 503] and attempt < max_retries - 1:
                    time.sleep(2 ** attempt)  # Exponential backoff
                    continue
                raise
            except socket.timeout:
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                raise

        return results.get('messages', []) if results else []

    def sort_messages_by_date(self, messages: list, descending: bool = True) -> list:
        """
        Sort messages by internal date (most recent first if descending)
        Gmail API returns messages sorted by arrival order (oldest first)
        so we need to sort them locally.
        """
        service = self.get_service()

        # Get internalDate for each message (Unix timestamp in milliseconds)
        messages_with_date = []
        for msg in messages:
            try:
                # Use 'metadata' format to get headers only (lighter than 'full')
                message = service.users().messages().get(
                    userId='me',
                    id=msg['id'],
                    format='metadata'
                ).execute()
                # internalDate is in milliseconds since epoch
                internal_date = message.get('internalDate', '0')
                messages_with_date.append({
                    'id': msg['id'],
                    'threadId': msg.get('threadId'),
                    'internalDate': int(internal_date)
                })
            except Exception as e:
                logger.error(f"Error getting message date {msg['id']}: {str(e)}")
                messages_with_date.append({
                    'id': msg['id'],
                    'threadId': msg.get('threadId'),
                    'internalDate': 0
                })

        # Sort by internalDate
        messages_with_date.sort(
            key=lambda x: x['internalDate'],
            reverse=descending
        )

        return messages_with_date

    def get_message(self, message_id: str, format_type: str = 'full', max_retries: int = 5):
        """
        Get full message details by ID
        format_type: 'minimal', 'metadata', 'full', 'raw'
        """
        service = self.get_service()

        for attempt in range(max_retries):
            try:
                message = service.users().messages().get(
                    userId='me',
                    id=message_id,
                    format=format_type
                ).execute()
                return message
            except HttpError as e:
                if e.resp.status in [500, 503] and attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                raise
            except socket.timeout:
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                raise
            except Exception as e:
                # Catch other network errors and retry
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                raise

    def get_message_details(self, message: dict) -> dict:
        """
        Extract detailed information from message
        """
        headers = message.get('payload', {}).get('headers', [])
        headers_dict = {h['name']: h['value'] for h in headers}

        # Get labels
        labels = message.get('labelIds', [])

        # Get body
        body = self._get_message_body(message.get('payload', {}))

        return {
            'id': message.get('id'),
            'thread_id': message.get('threadId'),
            'sender_email': self._extract_email(headers_dict.get('From', '')),
            'sender_name': headers_dict.get('From', '').split('<')[0].strip() if '<' in headers_dict.get('From', '') else '',
            'to': headers_dict.get('To', ''),
            'subject': headers_dict.get('Subject', ''),
            'date': headers_dict.get('Date', ''),
            'body': body['text'] if body else '',
            'body_html': body['html'] if body else '',
            'labels': labels,
            'size_bytes': message.get('sizeEstimate', 0)
        }

    def _get_message_body(self, payload: dict) -> dict:
        """Extract text body from message payload - handles all email formats"""
        body = {'text': '', 'html': ''}

        def extract_from_part(part: dict):
            """Recursively extract text/html from a payload part"""
            mime_type = part.get('mimeType', '')
            part_body = part.get('body', {})

            # Check for direct body data
            if 'data' in part_body:
                data = part_body['data']
                decoded = self._decode_base64(data)

                if mime_type == 'text/plain':
                    body['text'] = decoded
                elif mime_type == 'text/html':
                    body['html'] = decoded

            # Handle multipart/alternative, multipart/mixed, etc.
            if 'parts' in part:
                for sub_part in part['parts']:
                    extract_from_part(sub_part)

        # Start extraction from payload
        extract_from_part(payload)

        # Fallback: If still empty and payload has direct body
        if not body['text'] and not body['html']:
            if 'body' in payload:
                data = payload['body'].get('data', '')
                body['text'] = self._decode_base64(data)

        return body

    def _decode_base64(self, data: str) -> str:
        """Decode base64 encoded string"""
        import base64
        try:
            return base64.urlsafe_b64decode(data).decode('utf-8')
        except Exception:
            return ''

    def _extract_email(self, from_header: str) -> str:
        """Extract email address from From header"""
        if '<' in from_header:
            return from_header.split('<')[1].split('>')[0].strip()
        return from_header.strip()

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

    def add_label(self, message_id: str, label_id: str) -> dict:
        """Add a label to a message"""
        service = self.get_service()
        return service.users().messages().modify(
            userId='me',
            id=message_id,
            body={'addLabelIds': [label_id]}
        ).execute()

    def remove_label(self, message_id: str, label_id: str) -> dict:
        """Remove a label from a message"""
        service = self.get_service()
        return service.users().messages().modify(
            userId='me',
            id=message_id,
            body={'removeLabelIds': [label_id]}
        ).execute()

    def mark_as_read(self, message_id: str) -> dict:
        """Mark a message as read by removing the UNREAD label"""
        return self.remove_label(message_id, 'UNREAD')

    def get_inline_images(self, message: dict) -> dict:
        """
        Extract inline images from message payload
        Returns dict mapping content-id to image info
        """
        inline_images = {}
        payload = message.get('payload', {})

        def process_part(part: dict):
            content_id = part.get('contentId')
            filename = part.get('filename')
            content_type = part.get('mimeType', '')

            # Check if this is an inline image
            if content_id and content_type.startswith('image/'):
                # Check if there's an attachmentId (actual attachment)
                body = part.get('body', {})
                if body.get('attachmentId'):
                    inline_images[content_id] = {
                        'filename': filename or f'image_{content_id}',
                        'content_type': content_type,
                        'attachmentId': body['attachmentId']
                    }

            # Recursively process nested parts
            if 'parts' in part:
                for sub_part in part['parts']:
                    process_part(sub_part)

        process_part(payload)
        return inline_images


def get_gmail_client() -> GmailClient:
    """Factory function to get Gmail client"""
    return GmailClient()
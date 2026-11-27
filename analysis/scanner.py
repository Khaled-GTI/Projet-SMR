"""
Scanner Module
Scans URLs, attachments, and images for security threats
"""
import logging
import re
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse, unquote

from database.connection import SessionLocal
from database.models import Email, Attachment, Url, AnalysisLog

logger = logging.getLogger(__name__)


class EmailScanner:
    """Scans email content, URLs, attachments, and images"""

    def __init__(self):
        self.suspicious_extensions = {
            'executable': {'.exe', '.bat', '.cmd', '.scr', '.vbs', '.js', '.jar', '.ps1', '.msi', '.dll'},
            'document': {'.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pdf', '.md'},
            'compressed': {'.zip', '.rar', '.7z', '.tar', '.gz'},
            'image': {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.webp'}
        }
        self.attachment_download_dir = "data/attachments"

    def scan_email(self, email: Email) -> Dict[str, Any]:
        """
        Perform comprehensive scan on an email
        Returns detailed scan results
        """
        results = {
            "email_id": email.id,
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "url_scans": [],
            "attachment_scans": [],
            "image_scans": [],
            "content_scans": [],
            "overall_risk_score": 0.0,
            "threat_found": False
        }

        # Scan URLs - now using pre-extracted URLs from database
        urls = self._get_urls_from_db(email.id)
        for url in urls:
            url_result = self._scan_url(url, email.id)
            results["url_scans"].append(url_result)
            if url_result.get("malicious"):
                results["threat_found"] = True

        # Scan attachments - using enhanced attachment data
        attachments = self._get_attachments_with_content(email.id)
        for attachment in attachments:
            att_result = self._scan_attachment(attachment)
            results["attachment_scans"].append(att_result)
            if att_result.get("malicious"):
                results["threat_found"] = True

        # Scan images/attachments that could be screenshots
        images = self._extract_images(email, attachments)
        for img in images:
            img_result = self._scan_image(img)
            results["image_scans"].append(img_result)

        # Scan email content
        content_result = self._scan_content(email)
        results["content_scans"].append(content_result)
        if content_result.get("threat_found"):
            results["threat_found"] = True

        # Calculate overall risk score
        results["overall_risk_score"] = self._calculate_risk_score(results)

        return results

    def _get_urls_from_db(self, email_id: int) -> List[Url]:
        """Get pre-extracted URLs from database for an email"""
        db = SessionLocal()
        try:
            return db.query(Url).filter_by(email_id=email_id).all()
        finally:
            db.close()

    def _get_attachments_with_content(self, email_id: int) -> List[Dict[str, Any]]:
        """Get attachments with their content (base64 or file path)"""
        db = SessionLocal()
        try:
            attachments = db.query(Attachment).filter_by(email_id=email_id).all()
            result = []
            for a in attachments:
                att_dict = {
                    "id": a.id,
                    "filename": a.filename,
                    "content_type": a.content_type,
                    "size_bytes": a.size_bytes,
                    "download_url": a.download_url,
                    "content_id": a.content_id,
                    "is_inline": a.is_inline,
                    "is_downloaded": a.is_downloaded,
                    "data_base64": a.data_base64,
                    "file_path": a.file_path,
                    "local_path": a.local_path
                }
                result.append(att_dict)
            return result
        finally:
            db.close()

    def _extract_urls(self, email: Email) -> List[str]:
        """Fallback: Extract URLs from email content if not pre-extracted"""
        url_pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'
        urls = []

        if email.body:
            urls.extend(re.findall(url_pattern, email.body))
        if email.body_html:
            urls.extend(re.findall(url_pattern, email.body_html))

        # Remove duplicates while preserving order
        seen = set()
        unique_urls = []
        for url in urls:
            if url not in seen:
                seen.add(url)
                unique_urls.append(url)

        return unique_urls

    def _scan_url(self, url: Url, email_id: int) -> Dict[str, Any]:
        """Scan a single URL for threats (now accepts Url model object)"""
        result = {
            "url_id": url.id,
            "url": url.url,
            "url_hash": url.url_hash,
            "safe": url.safe,
            "is_downloaded": url.is_downloaded,
            "http_status": url.http_status,
            "content_type": url.content_type,
            "scan_details": {}
        }

        # Only perform scan if not already done
        if url.scan_result:
            try:
                stored_result = json.loads(url.scan_result)
                result.update(stored_result)
                return result
            except json.JSONDecodeError:
                pass

        try:
            parsed = urlparse(url.url)
            result["scan_details"]["hostname"] = parsed.hostname
            result["scan_details"]["scheme"] = parsed.scheme

            # Check for suspicious patterns
            suspicious_indicators = self._check_suspicious_patterns(url.url, parsed)
            result["scan_details"]["suspicious_indicators"] = suspicious_indicators

            if suspicious_indicators:
                result["threat_found"] = True
                result["malicious"] = True
                result["threat_level"] = "MEDIUM"
            else:
                result["threat_found"] = False
                result["malicious"] = False
                result["threat_level"] = "LOW"

        except Exception as e:
            logger.error(f"Error scanning URL {url.url}: {str(e)}")
            result["error"] = str(e)

        self._update_url_record(url.id, result)

        return result

    def _update_url_record(self, url_id: int, scan_result: Dict[str, Any]) -> None:
        """Update URL record with scan results"""
        db = SessionLocal()
        try:
            url = db.query(Url).filter_by(id=url_id).first()
            if url:
                url.safe = not scan_result.get("malicious", False)
                url.scan_result = json.dumps(scan_result)
                url.malicious = scan_result.get("malicious", False)
                db.commit()
        finally:
            db.close()

    def _check_suspicious_patterns(self, url: str, parsed) -> List[str]:
        """Check URL for suspicious patterns"""
        indicators = []
        hostname = parsed.hostname or ""

        # Check for IP address instead of domain
        ip_pattern = r'^\d+\.\d+\.\d+\.\d+$'
        if re.match(ip_pattern, hostname):
            indicators.append("IP_address_instead_of_domain")

        # Check for suspicious TLDs
        suspicious_tlds = ['.xyz', '.top', '.click', '.link', '.work', '.zip', '.info', '.ru', '.cn']
        for tld in suspicious_tlds:
            if hostname.lower().endswith(tld):
                indicators.append(f"suspicious_TLD_{tld}")

        # Check for URL shorteners
        shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'is.gd', 'v.gd', 'ow.ly', 'rb.gy']
        for shortener in shorteners:
            if shortener in hostname.lower():
                indicators.append(f"url_shortener_{shortener}")

        # Check for unusual port
        if ':' in hostname:
            indicators.append("unusual_port")

        # Check for obfuscated characters
        if '%' in url:
            indicators.append("url_encoding_detected")

        # Check for long URLs (potential obfuscation)
        if len(url) > 100:
            indicators.append("unusually_long_url")

        # Check for suspicious subdomains
        if 'login' in hostname.lower() and '.' in hostname:
            parts = hostname.split('.')
            if len(parts) > 2:
                subdomain = parts[0]
                if len(subdomain) > 10 or not subdomain.isalnum():
                    indicators.append("suspicious_subdomain")

        return indicators

    def _extract_images(self, email: Email, attachments: List[Dict]) -> List[Dict[str, Any]]:
        """Extract images from email body and attachments (enhanced)"""
        images = []

        # Check for image data in HTML (inline images/data URIs)
        if email.body_html:
            # Look for data URIs
            data_uri_pattern = r'data:image/[^;]+;base64,[^"\']+'
            for match in re.findall(data_uri_pattern, email.body_html):
                images.append({
                    "type": "inline_image_datauri",
                    "data_uri": match[:100] + "..." if len(match) > 100 else match,
                    "source": "email_body"
                })

            # Look for image tags with cid references
            img_pattern = r'<img[^>]+src=["\']cid:([^"\']+)[^>]*>'
            for cid in re.findall(img_pattern, email.body_html):
                # Find matching attachment
                matching_att = None
                for att in attachments:
                    if att.get("content_id") == cid:
                        matching_att = att
                        break

                images.append({
                    "type": "inline_image_cid",
                    "content_id": cid,
                    "filename": matching_att["filename"] if matching_att else "unknown",
                    "source": "email_body"
                })

            # Look for image tags with URLs
            url_img_pattern = r'<img[^>]+src=["\']([^"\']+)[^>]*>'
            for src in re.findall(url_img_pattern, email.body_html):
                if not src.startswith('cid:') and not src.startswith('data:'):
                    images.append({
                        "type": "image_tag_url",
                        "src": src,
                        "source": "email_body"
                    })

        # Check attachments for images
        for att in attachments:
            if att.get("is_inline"):
                ext = '.' + att['filename'].split('.')[-1].lower() if '.' in att['filename'] else ''
                if ext in self.suspicious_extensions['image']:
                    images.append({
                        "type": "inline_attachment",
                        "filename": att['filename'],
                        "content_id": att.get("content_id"),
                        "size_bytes": att['size_bytes'],
                        "content_type": att['content_type']
                    })

            # Also check regular attachments
            if not att.get("is_inline"):
                ext = '.' + att['filename'].split('.')[-1].lower() if '.' in att['filename'] else ''
                if ext in self.suspicious_extensions['image']:
                    images.append({
                        "type": "image_attachment",
                        "filename": att['filename'],
                        "size_bytes": att['size_bytes'],
                        "content_type": att['content_type']
                    })

        return images

    def _scan_image(self, image: Dict[str, Any]) -> Dict[str, Any]:
        """Scan an image for potential threats"""
        result = {
            "image_id": hashlib.md5(str(image).encode()).hexdigest()[:16],
            "image_type": image.get("type", "unknown"),
            "scanned": True,
            "malicious": False,
            "threat_found": False,
            "threat_level": "LOW",
            "scan_details": {}
        }

        # Check for suspicious image sources
        if image.get("type") == "inline_image_datauri":
            result["scan_details"]["inline_image"] = True
            result["scan_details"]["warning"] = "Inline image detected - could contain tracking pixels"

        if image.get("type") == "inline_image_cid":
            result["scan_details"]["cid_reference"] = image.get("content_id")
            result["scan_details"]["filename"] = image.get("filename")

        if image.get("type") == "image_attachment":
            result["scan_details"]["filename"] = image.get("filename", "unknown")
            result["scan_details"]["size_bytes"] = image.get("size_bytes", 0)

            # Large images could hide data
            if image.get("size_bytes", 0) > 5000000:  # 5MB
                result["scan_details"]["large_image"] = True
                result["scan_details"]["warning"] = "Large image file - could contain hidden data"

        return result

    def _scan_attachment(self, attachment: Dict[str, Any]) -> Dict[str, Any]:
        """Scan a single attachment (enhanced with content access)"""
        filename = attachment.get("filename", "unknown")
        ext = '.' + filename.split('.')[-1].lower() if '.' in filename else ''

        result = {
            "attachment_id": attachment.get("id", 0),
            "filename": filename,
            "content_type": attachment.get("content_type", "application/octet-stream"),
            "size_bytes": attachment.get("size_bytes", 0),
            "extension": ext,
            "is_inline": attachment.get("is_inline", False),
            "content_id": attachment.get("content_id"),
            "is_downloaded": attachment.get("is_downloaded", False),
            "scanned": True,
            "malicious": False,
            "threat_found": False,
            "threat_level": "LOW",
            "scan_details": {}
        }

        # Check file extension for suspicious types
        ext_lower = ext.lower()

        if ext_lower in self.suspicious_extensions['executable']:
            result["malicious"] = True
            result["threat_found"] = True
            result["threat_level"] = "CRITICAL"
            result["scan_details"]["suspicious_extension"] = ext
            result["scan_details"]["risk"] = "Executable file - could contain malware"

        elif ext_lower in self.suspicious_extensions['compressed']:
            result["scan_details"]["compressed"] = True
            result["scan_details"]["warning"] = "Compressed file - contents not visible"

        elif ext_lower in self.suspicious_extensions['document']:
            result["scan_details"]["document_type"] = ext
            result["scan_details"]["note"] = "Document file - check macros"

        # Check file size
        size = attachment.get("size_bytes", 0)
        if size > 10000000:  # 10MB
            result["scan_details"]["large_file"] = True
            result["scan_details"]["warning"] = "Large attachment size"

        # Check for suspicious filenames
        suspicious_patterns = ['invoice', 'order', 'urgent', 'password', 'login', 'verify']
        for pattern in suspicious_patterns:
            if pattern in filename.lower():
                result["scan_details"]["suspicious_filename_pattern"] = pattern
                if result["threat_level"] != "CRITICAL":
                    result["threat_level"] = "MEDIUM"
                break

        # Check if attachment was actually downloaded
        if not attachment.get("is_downloaded"):
            result["scan_details"]["warning"] = "Attachment content not downloaded"

        # If content is available, perform deeper scan
        if attachment.get("is_downloaded"):
            if attachment.get("data_base64"):
                # Content stored in database
                result["scan_details"]["content_available"] = "database"
                # Could add content-based scanning here
            elif attachment.get("file_path"):
                # Content stored in file system
                result["scan_details"]["content_available"] = "filesystem"
                result["scan_details"]["file_path"] = attachment.get("file_path")
                # Could add file-based scanning here

        return result

    def _scan_content(self, email: Email) -> Dict[str, Any]:
        """Scan email content for suspicious patterns"""
        result = {
            "scan_type": "content_analysis",
            "threat_found": False,
            "malicious": False,
            "indicators": [],
            "details": {}
        }

        content = (email.body or "") + (email.body_html or "")

        # Check for phishing indicators
        phishing_patterns = {
            "urgent_action": [r'\burgent\b', r'\bimmediate\b', r'\basap\b', r'\b24\s*hours\b', r'\bact\s*now\b'],
            "financial": [r'\bpassword\b', r'\baccount\s*verif', r'\bbank\s*account\b', r'\bsocial\s*security\b', r'\bcredit\s*card\b'],
            "suspicious_links": [r'\bclick\s*here\b', r'\bverify\s*your\b', r'\bupdate\s*your\b', r'\bconfirm\s*your\b'],
            "sender_spoofing": [r'\bsupport\b', r'\bservice\b', r'\badmin\b', r'\bsystem\b']
        }

        for category, patterns in phishing_patterns.items():
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    result["indicators"].append(f"pattern_{category}")
                    result["threat_found"] = True

        # Check sender domain
        if email.sender_email:
            result["details"]["sender_domain"] = email.sender_email.split('@')[-1] if '@' in email.sender_email else email.sender_email
            result["details"]["sender_email"] = email.sender_email

        # Check for mismatched display name and email
        if email.sender_name and email.sender_email:
            if email.sender_name.lower() not in email.sender_email.lower() and email.sender_email.split('@')[0].lower() not in email.sender_name.lower():
                result["indicators"].append("sender_name_mismatch")
                result["threat_found"] = True

        if result["threat_found"]:
            result["malicious"] = True
            result["threat_level"] = "MEDIUM"
        else:
            result["threat_level"] = "LOW"

        return result

    def _calculate_risk_score(self, scan_results: Dict[str, Any]) -> float:
        """Calculate overall risk score from all scans"""
        score = 0.0

        # URL scans contribute to score
        url_scans = scan_results.get("url_scans", [])
        malicious_urls = sum(1 for u in url_scans if u.get("malicious"))
        suspicious_urls = sum(1 for u in url_scans if u.get("threat_found") and not u.get("malicious"))

        if malicious_urls > 0:
            score += 0.3 * min(malicious_urls, 3)  # Max 0.9 from malicious URLs
        if suspicious_urls > 0:
            score += 0.05 * suspicious_urls

        # Attachment scans contribute
        att_scans = scan_results.get("attachment_scans", [])
        for att_scan in att_scans:
            if att_scan.get("malicious"):
                score += 0.5
            elif att_scan.get("threat_found"):
                score += 0.15

        # Image scans
        img_scans = scan_results.get("image_scans", [])
        for img_scan in img_scans:
            if img_scan.get("threat_found"):
                score += 0.05

        # Content scans
        content_scans = scan_results.get("content_scans", [])
        for content_scan in content_scans:
            if content_scan.get("malicious"):
                score += 0.2

        return min(round(score, 4), 1.0)  # Cap at 1.0

    def save_scan_log(self, email_id: int, results: Dict[str, Any]) -> AnalysisLog:
        """Save scan results to database"""
        db = SessionLocal()
        try:
            log = AnalysisLog(
                email_id=email_id,
                analysis_type="URL_AND_ATTACHMENT_SCAN",
                result=results,
                score_contributions={
                    "url_risk": sum(0.3 if u.get("malicious") else 0.05 for u in results.get("url_scans", [])),
                    "attachment_risk": sum(0.5 if a.get("malicious") else 0.15 for a in results.get("attachment_scans", [])),
                    "image_risk": sum(0.05 if i.get("threat_found") else 0 for i in results.get("image_scans", [])),
                    "content_risk": sum(0.2 if c.get("malicious") else 0 for c in results.get("content_scans", []))
                }
            )
            db.add(log)
            db.commit()
            db.refresh(log)
            return log
        finally:
            db.close()

    def download_attachment_content(self, attachment_id: int) -> Optional[str]:
        """
        Download attachment content from Gmail API
        Returns file path or base64 data
        """
        import base64

        db = SessionLocal()
        try:
            attachment = db.query(Attachment).filter_by(id=attachment_id).first()
            if not attachment or not attachment.download_url:
                return None

            # Extract attachment ID from download URL
            # URL format: https://gmail.googleapis.com/gmail/v1/users/me/messages/{msgId}/attachments/{attId}
            att_id = attachment.download_url.split('/')[-1]

            # Download from Gmail API
            gmail_client = __import__('gmail.gmail_client', fromlist=['GmailClient']).GmailClient()
            service = gmail_client.get_service()

            gAttachment = service.users().messages().attachments().get(
                userId='me',
                messageId=attachment.download_url.split('/messages/')[1].split('/attachments/')[0],
                id=att_id
            ).execute()

            data = gAttachment.get('data', '')
            decoded_data = base64.urlsafe_b64decode(data)

            # Determine storage strategy
            size = len(decoded_data)
            max_db_size = 1000000  # 1MB

            if size <= max_db_size:
                attachment.data_base64 = base64.b64encode(decoded_data).decode('utf-8')
                attachment.local_path = None
            else:
                content_hash = hashlib.md5(decoded_data).hexdigest()
                filename = f"attachment_{attachment_id}_{content_hash[:8]}.{attachment.content_type.split('/')[-1] or 'bin'}"
                file_path = os.path.join(self.attachment_download_dir, filename)

                os.makedirs(self.attachment_download_dir, exist_ok=True)
                with open(file_path, 'wb') as f:
                    f.write(decoded_data)

                attachment.file_path = file_path
                attachment.local_path = file_path

            attachment.is_downloaded = True
            attachment.downloaded_at = datetime.now(timezone.utc)
            db.commit()

            return file_path if size > max_db_size else 'database'

        except Exception as e:
            logger.error(f"Error downloading attachment {attachment_id}: {str(e)}")
            return None
        finally:
            db.close()


def scan_email(email: Email) -> Dict[str, Any]:
    """Convenience function to scan an email"""
    scanner = EmailScanner()
    results = scanner.scan_email(email)
    scanner.save_scan_log(email.id, results)
    return results


def send_scan_results_email(recipient_email: str, scan_results: Dict[str, Any], email_obj: Email = None) -> bool:
    """Send scan results via email"""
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
        msg["Subject"] = f"Email Scan Report: {email_obj.subject if email_obj else 'Scan Summary'}"

        body = f"""
        Email Scan Report
        =================

        Scan Timestamp: {datetime.now(timezone.utc).isoformat()}

        Email Details:
        --------------
        Subject: {email_obj.subject if email_obj else 'N/A'}
        From: {email_obj.sender_email if email_obj else 'N/A'}

        Scan Results:
        -------------
        Overall Risk Score: {scan_results.get('overall_risk_score', 'N/A')}
        Threat Found: {scan_results.get('threat_found', False)}

        URL Scans: {len(scan_results.get('url_scans', []))} URLs checked
        Attachment Scans: {len(scan_results.get('attachment_scans', []))} attachments checked
        Image Scans: {len(scan_results.get('image_scans', []))} images checked

        --
        Automated message from Email Analyzer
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
        logger.error(f"Failed to send scan email: {str(e)}")
        return False


if __name__ == "__main__":
    import json
    import sys
    from database.connection import init_db

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    print("=" * 60)
    print("Email Scanner - Test Module")
    print("=" * 60)

    init_db()
    print("Database initialized.")

    db = SessionLocal()
    try:
        email = db.query(Email).first()
        if not email:
            print("\nNo emails found in database. Please run email fetcher first.")
            sys.exit(1)

        print(f"\nScanning email: {email.subject}")
        print(f"From: {email.sender_email}")

        scanner = EmailScanner()
        results = scanner.scan_email(email)

        print("\n" + "=" * 60)
        print("SCAN RESULTS")
        print("=" * 60)
        print(json.dumps(results, indent=2, default=str))

    finally:
        db.close()
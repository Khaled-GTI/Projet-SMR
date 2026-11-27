"""
Email Analyzer - Complete Analysis Pipeline
Orchestrates three parallel analyses: attachments, URLs, and content
Uses LLM Aggregator for final decision making with legitimacy confidence scoring

T10: Snapshot immuable et pré-étapes
T11-c: Asynchronous orchestration with asyncio

- SnapshotEmail: dataclass(frozen=True) contenant toutes les données nécessaires
- Détachement complet des objets SQLAlchemy
- Pré-étapes: récupération des données avant les 3 branches
- Asynchronous parallel execution with asyncio.gather, asyncio.to_thread, asyncio.wait_for
- Soft timeout with task tracking and cleanup
- Decision resolution via resolve_decision from decision_flow module
"""
import logging
import json
import sys
import asyncio
import functools
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple, Callable, Awaitable
from concurrent.futures import ThreadPoolExecutor, as_completed

from database.connection import init_db, SessionLocal
from database.models import Email, AnalysisLog, Attachment, Url
from analysis.attachment_analyzer import AttachmentAnalyzer, analyze_attachments
from analysis.url_analyzer import URLAnalyzer, analyze_urls
from analysis.content_analyzer import ContentAnalyzer, analyze_content
from analysis.llm_aggregator import LLMAggregator, aggregate_analyses
from analysis.contracts import BranchResult, BranchStatus
from scoring.decision_engine import process_email_decision
from reporting.formatter import format_result
from analysis.decision_flow import resolve_decision, DecisionResult

# ============================================================================
# BRANCH NAMES AND NORMALIZATION - T11-c
# ============================================================================

BRANCH_NAMES: Tuple[str, ...] = ("attachment", "url", "content")


def _normalize_branch_results(names: Tuple[str, ...], raw_results: List[Any]) -> Dict[str, BranchResult]:
    """
    Normalize raw gather results into a dict with exactly the 3 branch names.

    Results are associated BY POSITION (gather preserves order from names tuple).
    This function handles:
    - BranchResult instances (including NOT_APPLICABLE) -> kept as-is
    - Tuple (name, BranchResult) -> extract BranchResult
    - Exception/CancelledError -> BranchResult(ERROR) with error=type+message
    - Dict/None/other -> BranchResult(INVALID_OUTPUT)
    - Missing result (shorter list) -> BranchResult(ERROR, error="branch missing")

    Args:
        names: Tuple of branch names in the order they were gathered
        raw_results: List of results from asyncio.gather

    Returns:
        Dict with exactly the 3 branch names, never "unknown"
    """
    print("[DEBUG] _normalize_branch_results: Starting normalization...")
    print(f"[DEBUG] _normalize_branch_results: names={names}, raw_results count={len(raw_results)}")
    results: Dict[str, BranchResult] = {}

    for idx, name in enumerate(names):
        if idx >= len(raw_results):
            print(f"[DEBUG] _normalize_branch_results: branch '{name}' missing (only {len(raw_results)} results)")
            results[name] = BranchResult(
                status=BranchStatus.ERROR,
                error="branch missing"
            )
        else:
            result = raw_results[idx]
            if isinstance(result, BranchResult):
                print(f"[DEBUG] _normalize_branch_results: branch '{name}' got BranchResult with status={result.status.value}")
                results[name] = result
            elif isinstance(result, tuple) and len(result) == 2:
                _, branch_result = result
                if isinstance(branch_result, BranchResult):
                    results[name] = branch_result
                else:
                    results[name] = BranchResult(
                        status=BranchStatus.INVALID_OUTPUT,
                        error=f"Invalid result type in tuple: {type(branch_result).__name__}"
                    )
            elif isinstance(result, BaseException):
                results[name] = BranchResult(
                    status=BranchStatus.ERROR,
                    error=f"{type(result).__name__}: {result}"
                )
            else:
                results[name] = BranchResult(
                    status=BranchStatus.INVALID_OUTPUT,
                    error=f"Invalid result type: {type(result).__name__}"
                )

    # Ensure exactly the 3 expected branch names
    print(f"[DEBUG] _normalize_branch_results: Final results: {list(results.keys())}")
    return {name: results[name] for name in names}


# Configure logging - shorter, more formal format
logging.basicConfig(
    level=logging.INFO,
    format='%(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# ============================================================================
# SNAPSHOT IMMUABLE - T10
# ============================================================================

@dataclass(frozen=True)
class SnapshotAttachment:
    """
    Snapshot immuable d'une pièce jointe.
    frozen=True garantit l'immuabilité superficielle.
    """
    id: int
    email_id: int
    filename: str
    content_type: str
    size_bytes: int
    download_url: Optional[str]
    data_base64: Optional[str]
    file_path: Optional[str]
    content_id: Optional[str]
    is_inline: bool
    is_downloaded: bool
    download_error: Optional[str]
    local_path: Optional[str]
    scanned: bool
    scan_result: Optional[str]
    malicious: bool
    created_at: datetime
    downloaded_at: Optional[datetime]


@dataclass(frozen=True)
class SnapshotUrl:
    """
    Snapshot immuable d'une URL.
    frozen=True garantit l'immuabilité superficielle.
    """
    id: int
    email_id: int
    url: str
    url_hash: str
    title: Optional[str]
    page_content: Optional[str]
    is_downloaded: bool
    download_error: Optional[str]
    http_status: Optional[int]
    content_type: Optional[str]
    safe: Optional[bool]
    scan_result: Optional[str]
    malicious: bool
    created_at: datetime
    downloaded_at: Optional[datetime]


@dataclass(frozen=True)
class SnapshotEmail:
    """
    Snapshot immuable des données d'un email nécessaires à l'analyse.

    Ce snapshot est :
    - frozen=True: impossible à modifier après création
    - Détaché de SQLAlchemy: pas de références aux objets ORM
    - Contient uniquement les données nécessaires aux 3 analyzers

    L'immuabilité profonde est assurée en utilisant :
    - dataclass(frozen=True) pour les objets de haut niveau
    - SnapshotAttachment/SnapshotUrl pour les collections imbriquées
    - Tuple pour les listes (type Tuple[T, ...])
    - Valeurs primitives immuables (str, int, float, bool, None, datetime)
    """
    # Identifiants
    id: int
    gmail_thread_id: Optional[str]
    gmail_message_id: Optional[str]

    # Informations d'expéditeur
    sender_email: Optional[str]
    sender_name: Optional[str]

    # Contenu
    subject: Optional[str]
    body: Optional[str]
    body_html: Optional[str]

    # Métadonnées
    received_at: Optional[datetime]
    status: Optional[str]
    created_at: Optional[datetime]
    updated_at: Optional[datetime]

    # Attachements (tuple de SnapshotAttachment - immuable profond)
    attachments: Tuple[SnapshotAttachment, ...] = field(default_factory=tuple)

    # URLs (tuple de SnapshotUrl - immuable profond)
    urls: Tuple[SnapshotUrl, ...] = field(default_factory=tuple)

    # Labels (dict converti en tuple de paires pour immutabilité)
    labels: Tuple[Tuple[str, Any], ...] = field(default_factory=tuple)

    # Score et décision (pour traçabilité)
    score: Optional[float] = None
    decision: Optional[str] = None
    confidence_in_legitimacy: Optional[float] = None
    final_decision: Optional[str] = None

    # Headers (optionnel, pour ContentAnalyzer)
    headers: Optional[Dict[str, Any]] = field(default_factory=dict)


class EmailLikeSnapshot:
    """
    Adaptateur immuable pour permettre aux analyzers de fonctionner sans SQLAlchemy.

    Ce wrapper expose les mêmes attributs que l'objet Email ORM, mais utilise
    les données du SnapshotEmail. Il est conçu pour le duck typing.

    Attributes exposés:
    - id, gmail_thread_id, gmail_message_id
    - sender_email, sender_name
    - subject, body, body_html
    - received_at, status, created_at, updated_at
    - headers (optionnel)
    - conversation_context (optionnel, pour compatibilité future)
    """

    def __init__(self, snapshot: SnapshotEmail):
        """
        Initialize adapter from snapshot.

        Args:
            snapshot: SnapshotEmail with all necessary data
        """
        self._snapshot = snapshot

    @property
    def id(self) -> int:
        return self._snapshot.id

    @property
    def gmail_thread_id(self) -> Optional[str]:
        return self._snapshot.gmail_thread_id

    @property
    def gmail_message_id(self) -> Optional[str]:
        return self._snapshot.gmail_message_id

    @property
    def sender_email(self) -> Optional[str]:
        return self._snapshot.sender_email

    @property
    def sender_name(self) -> Optional[str]:
        return self._snapshot.sender_name

    @property
    def subject(self) -> Optional[str]:
        return self._snapshot.subject

    @property
    def body(self) -> Optional[str]:
        return self._snapshot.body

    @property
    def body_html(self) -> Optional[str]:
        return self._snapshot.body_html

    @property
    def received_at(self) -> Optional[datetime]:
        return self._snapshot.received_at

    @property
    def status(self) -> Optional[str]:
        return self._snapshot.status

    @property
    def created_at(self) -> Optional[datetime]:
        return self._snapshot.created_at

    @property
    def updated_at(self) -> Optional[datetime]:
        return self._snapshot.updated_at

    @property
    def headers(self) -> Optional[Dict[str, Any]]:
        return self._snapshot.headers

    @property
    def conversation_context(self) -> Optional[str]:
        """Property pour compatibilité future si nécessaire"""
        return None

    @property
    def labels(self) -> Dict[str, Any]:
        """Convertir le tuple de paires en dict pour compatibilité.

        Note: Si les clés sont des tuples (valeurs imbriquées converties),
        elles seront converties en str pour le dict result.
        """
        result = {}
        for key, value in self._snapshot.labels:
            # Convertir la clé en str si elle est un tuple (immutabilité profonde)
            str_key = str(key) if isinstance(key, tuple) else key
            result[str_key] = value
        return result


def _to_immutable(value: Any) -> Any:
    """
    Convertir récursivement une valeur en version immuable.

    - dict -> tuple de paires (clé, valeur_convertie)
    - list -> tuple des éléments convertis
    - set -> frozenset des éléments convertis
    - valeurs primitives (str, int, float, bool, None, datetime) inchangées
    """
    if value is None or isinstance(value, (str, int, float, bool, datetime)):
        return value
    if isinstance(value, dict):
        return tuple((_to_immutable(k), _to_immutable(v)) for k, v in sorted(value.items()))
    if isinstance(value, list):
        return tuple(_to_immutable(v) for v in value)
    if isinstance(value, set):
        return frozenset(_to_immutable(v) for v in value)
    # Pour tout autre type, le conserver tel quel (l'erreur sera détectée)
    return value


def _to_tuple_labels(labels_data: Optional[Any]) -> Tuple[Tuple[str, Any], ...]:
    """
    Convertir des labels (dict, liste, ou autre) en tuple de paires (key, value) pour immutabilité profonde.
    Les valeurs sont récursivement converties en structures immuables.

    Gère plusieurs cas :
    - dict: labels_dict = {"INBOX": true, "UNREAD": true}
    - liste de strings: labels_list = ["INBOX", "UNREAD"]
    - liste de listes: [["INBOX", true], ["UNREAD", true]]
    - autres types: retourne tuple vide
    """
    if not labels_data:
        return tuple()

    labels_dict = {}

    # Si c'est un dictionnaire
    if isinstance(labels_data, dict):
        labels_dict = labels_data

    # Si c'est une liste
    elif isinstance(labels_data, list):
        for item in labels_data:
            if isinstance(item, str):
                # Format: ["INBOX", "UNREAD"]
                labels_dict[item] = True
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                # Format: [["INBOX", true], ["UNREAD", true]]
                key, value = item[0], item[1]
                if isinstance(key, str):
                    labels_dict[key] = value
            elif isinstance(item, dict):
                # Format: [{"INBOX": true}, {"UNREAD": true}]
                labels_dict.update(item)

    # Si c'est autre chose (string seul, etc.)
    else:
        labels_dict[str(labels_data)] = True

    # Si labels_dict n'est pas un dict après traitement, retourner vide
    if not isinstance(labels_dict, dict) or not labels_dict:
        return tuple()

    return tuple((_to_immutable(k), _to_immutable(v)) for k, v in sorted(labels_dict.items()))


def _failed_branches(results: Dict[str, Any]) -> List[str]:
    """
    Helper to identify failed analyses from parallel results.

    A branch is considered failed if:
    - The result is not a BranchResult instance
    - The result.status is BranchStatus.ERROR
    - The result.status is BranchStatus.TIMEOUT
    - The result.status is BranchStatus.INVALID_OUTPUT

    SUCCESS and NOT_APPLICABLE are NOT failures.

    Args:
        results: Dict mapping analysis names to BranchResult instances

    Returns:
        List of analysis names that failed
    """
    failed = []
    for name, result in results.items():
        # Not a failure if not a BranchResult (will be caught by error handling)
        # or if status is SUCCESS or NOT_APPLICABLE
        if not isinstance(result, BranchResult):
            failed.append(name)
        elif result.status in (BranchStatus.ERROR, BranchStatus.TIMEOUT, BranchStatus.INVALID_OUTPUT):
            failed.append(name)
    return failed


# ============================================================================
# WORKER LIMITING - T11-c: Soft timeout and late task management
# ============================================================================

# Global semaphore for limiting concurrent workers (max 10)
# This replaces ActiveTaskRegistry with a proper bounded semaphore
_worker_semaphore: Optional[threading.BoundedSemaphore] = None
# Event shared across workers to signal shutdown/abandonment
_global_shutdown_event: Optional[threading.Event] = None
# Dedicated executor for worker threads with exact limit (max_workers=10)
# Workers are queued in the executor, semaphore provides additional layer
_worker_executor: Optional[ThreadPoolExecutor] = None

# ============================================================================
# GLOBAL FUTURE TRACKING - T11-c: Late result management
# ============================================================================

# Global set for tracking all futures (branches + aggregator)
# Protected by _tracked_futures_lock for thread safety
_tracked_futures: Optional[set] = None
_tracked_futures_lock: Optional[threading.Lock] = None


def _get_tracked_futures() -> set:
    """Get or create the global tracked futures set."""
    global _tracked_futures
    if _tracked_futures is None:
        _tracked_futures = set()
    return _tracked_futures


def _get_tracked_futures_lock() -> threading.Lock:
    """Get or create the lock for tracked futures."""
    global _tracked_futures_lock
    if _tracked_futures_lock is None:
        _tracked_futures_lock = threading.Lock()
    return _tracked_futures_lock


def _track_future(future: Any) -> None:
    """Add a future to the global tracking set."""
    lock = _get_tracked_futures_lock()
    futures_set = _get_tracked_futures()
    with lock:
        futures_set.add(future)


def _untrack_future(future: Any) -> None:
    """Remove a future from the global tracking set."""
    lock = _get_tracked_futures_lock()
    futures_set = _get_tracked_futures()
    with lock:
        futures_set.discard(future)


def _cleanup_done_futures() -> None:
    """Remove completed futures from the tracking set."""
    lock = _get_tracked_futures_lock()
    futures_set = _get_tracked_futures()
    with lock:
        # Create a list of futures to remove to avoid modifying during iteration
        to_remove = [f for f in futures_set if f.done()]
        for f in to_remove:
            futures_set.discard(f)


def _report_late_results() -> None:
    """Report any late results found in the tracking set."""
    lock = _get_tracked_futures_lock()
    futures_set = _get_tracked_futures()
    with lock:
        for future in list(futures_set):
            if future.done():
                # Retrieve result or exception to prevent "unawaited future" warnings
                try:
                    result = future.result()
                    logger.debug(f"Late result for future: {type(result).__name__}")
                except Exception as e:
                    logger.warning(f"Late exception for future: {type(e).__name__}: {e}")
                futures_set.discard(future)


def _get_worker_semaphore() -> threading.BoundedSemaphore:
    """Get or create the global worker semaphore."""
    global _worker_semaphore
    if _worker_semaphore is None:
        _worker_semaphore = threading.BoundedSemaphore(value=10)
    return _worker_semaphore


def _get_global_shutdown_event() -> threading.Event:
    """Get or create the global shutdown event."""
    global _global_shutdown_event
    if _global_shutdown_event is None:
        _global_shutdown_event = threading.Event()
    return _global_shutdown_event


def _get_worker_executor() -> ThreadPoolExecutor:
    """Get or create the dedicated worker executor."""
    global _worker_executor
    if _worker_executor is None:
        _worker_executor = ThreadPoolExecutor(
            max_workers=10,
            thread_name_prefix="worker_thread_"
        )
    return _worker_executor


def _shutdown_worker_executor() -> None:
    """Shutdown and clear the worker executor."""
    global _worker_executor
    if _worker_executor is not None:
        _worker_executor.shutdown(wait=True)
        _worker_executor = None


def _reset_global_state() -> None:
    """Reset global state for testing purposes.

    Important: The order of cleanup is critical to avoid race conditions:
    1. First, signal shutdown to stop new work
    2. Then shutdown executor and wait for workers to finish
    3. Finally, clear tracking structures
    """
    global _worker_semaphore, _global_shutdown_event, _worker_executor, _tracked_futures, _tracked_futures_lock

    # Step 1: Signal shutdown to stop new work
    shutdown_event = _get_global_shutdown_event()
    shutdown_event.set()

    # Step 2: Shutdown executor and wait for workers to finish
    _shutdown_worker_executor()

    # Step 3: Clear tracking structures (no new futures can be added after this)
    # First, clean up any completed futures from the tracking set
    _cleanup_done_futures()

    # Reset individual globals
    _tracked_futures = None
    _tracked_futures_lock = None
    _worker_semaphore = None
    _global_shutdown_event = None


def create_email_snapshot(email: Email, attachments: List[Attachment], urls: List[Url]) -> SnapshotEmail:
    """
    Create an immutable snapshot from SQLAlchemy objects.

    This function:
    - Copies all necessary data from ORM objects
    - Converts to SnapshotAttachment/SnapshotUrl for deep immutability
    - Ensures no SQLAlchemy references remain
    - Convertit labels dict en tuple de paires pour immutabilité

    Args:
        email: Email ORM object
        attachments: List of Attachment ORM objects
        urls: List of Url ORM objects

    Returns:
        SnapshotEmail: Immutable snapshot of email data
    """
    # Convert attachments to SnapshotAttachment objects
    attachments_list = []
    for att in attachments:
        attachments_list.append(SnapshotAttachment(
            id=att.id,
            email_id=att.email_id,
            filename=att.filename or "",
            content_type=att.content_type or "",
            size_bytes=att.size_bytes or 0,
            download_url=att.download_url,
            data_base64=att.data_base64,
            file_path=att.file_path,
            content_id=att.content_id,
            is_inline=att.is_inline or False,
            is_downloaded=att.is_downloaded or False,
            download_error=att.download_error,
            local_path=att.local_path,
            scanned=att.scanned or False,
            scan_result=att.scan_result,
            malicious=att.malicious or False,
            created_at=att.created_at,
            downloaded_at=att.downloaded_at,
        ))

    # Convert urls to SnapshotUrl objects
    urls_list = []
    for url in urls:
        urls_list.append(SnapshotUrl(
            id=url.id,
            email_id=url.email_id,
            url=url.url or "",
            url_hash=url.url_hash or "",
            title=url.title,
            page_content=url.page_content,
            is_downloaded=url.is_downloaded or False,
            download_error=url.download_error,
            http_status=url.http_status,
            content_type=url.content_type,
            safe=url.safe,
            scan_result=url.scan_result,
            malicious=url.malicious or False,
            created_at=url.created_at,
            downloaded_at=url.downloaded_at,
        ))

    return SnapshotEmail(
        id=email.id,
        gmail_thread_id=email.gmail_thread_id,
        gmail_message_id=email.gmail_message_id,
        sender_email=email.sender_email,
        sender_name=email.sender_name,
        subject=email.subject,
        body=email.body,
        body_html=email.body_html,
        received_at=email.received_at,
        status=email.status,
        created_at=email.created_at,
        updated_at=email.updated_at,
        attachments=tuple(attachments_list),
        urls=tuple(urls_list),
        labels=_to_tuple_labels(email.labels),
        score=email.score,
        decision=email.decision,
        confidence_in_legitimacy=email.confidence_in_legitimacy,
        final_decision=email.final_decision,
    )


class EmailAnalyzer:
    """Complete email analyzer orchestrating parallel analysis steps"""

    def __init__(self, model_path: str = None, db: Any = None):
        """
        Initialize Email Analyzer

        Args:
            model_path: Path to Qwen model (default: Qwen/Qwen2.5-4B)
            db: Optional database session
        """
        self.model_path = model_path or "Qwen/Qwen2.5-4B"
        self.db = db
        # No persistent DB session - each analysis method creates its own

    def _restore_status_after_failure_sync(self, email_id: int, original_status: Optional[str]) -> None:
        """
        Synchronous version of _restore_status_after_failure for analyze_single_email.

        Args:
            email_id: Email ID to restore
            original_status: Status to restore (None if status was never set to ANALYZING)
        """
        error_db = SessionLocal()
        try:
            email_to_restore = error_db.query(Email).filter_by(id=email_id).first()
            if email_to_restore and email_to_restore.status == "ANALYZING":
                if original_status is not None:
                    email_to_restore.status = original_status
                else:
                    # If original_status is None, set to NEW (default for unanalyzed)
                    email_to_restore.status = "NEW"
                error_db.commit()
                logger.info(f"Restored email ID {email_id} status to {email_to_restore.status} after error")
        except Exception as restore_error:
            logger.error(f"Failed to restore status for email ID {email_id}: {restore_error}")
            # Rollback the restore attempt
            error_db.rollback()
        finally:
            error_db.close()

    def analyze_single_email(self, email_id: int) -> Dict[str, Any]:
        """
        Perform complete parallel analysis on a single email
        Returns comprehensive analysis report with final decision

        Workflow:
        1. Run three analyses in parallel (attachments, URLs, content)
        2. Wait for all results
        3. Aggregate results using LLM
        4. Make final decision based on legitimacy confidence
        """
        logger.info(f"Starting parallel analysis for email ID: {email_id}")

        # Create a short-lived session for this analysis
        db = SessionLocal()
        # Initialize to None to avoid UnboundLocalError if exception occurs before status is set
        original_status: Optional[str] = None
        try:
            email = db.query(Email).filter_by(id=email_id).first()
            if not email:
                return {"success": False, "error": "Email not found"}

            # Save the original status BEFORE changing to ANALYZING
            # This will be used to restore if an exception occurs during analysis
            original_status = email.status

            # Update status
            email.status = "ANALYZING"
            db.commit()

            results = {
                "email_id": email_id,
                "subject": email.subject,
                "sender": email.sender_email,
                "body": email.body,
                "body_html": email.body_html,
                "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
                "parallel_analyses": {},
                "aggregation": {},
                "final_decision": {}
            }

            # Step 1: Load snapshot data with a short-lived session
            # This ensures the session is closed BEFORE parallel analyses start
            print("[DEBUG] Starting _load_snapshot_data...")
            logger.info("Step 1/4: Loading snapshot data...")
            snapshot, attachments_list, urls_list = self._load_snapshot_data(db, email.id)
            print(f"[DEBUG] _load_snapshot_data completed: {len(attachments_list)} attachments, {len(urls_list)} URLs")

            # Now start parallel analyses with NO DB session held
            print("[DEBUG] Starting _run_parallel_analyses_sync...")
            logger.info("Step 1/4: Running three analyses in parallel...")
            snapshot, parallel_results = self._run_parallel_analyses_sync(snapshot, attachments_list, urls_list)
            print(f"[DEBUG] _run_parallel_analyses_sync completed: {list(parallel_results.keys())}")

            results["parallel_analyses"] = parallel_results

            # Store snapshot for potential future use (e.g., audit trail)
            results["snapshot"] = {
                "email_id": snapshot.id,
                "attachments_count": len(snapshot.attachments),
                "urls_count": len(snapshot.urls),
            }

            # Check if any analysis failed using helper
            failed_analyses = _failed_branches(parallel_results)
            if failed_analyses:
                logger.warning(f"Some analyses failed: {failed_analyses}")

            # Step 2: Aggregate results using LLM
            print("[DEBUG] Starting Step 2/4: Aggregation...")
            logger.info("Step 2/4: Aggregating analysis results...")
            try:
                attachment_result = parallel_results.get("attachment", BranchResult(status=BranchStatus.ERROR, error="branch missing"))
                url_result = parallel_results.get("url", BranchResult(status=BranchStatus.ERROR, error="branch missing"))
                content_result = parallel_results.get("content", BranchResult(status=BranchStatus.ERROR, error="branch missing"))

                print("[DEBUG] Creating LLMAggregator...")
                aggregator = LLMAggregator(temperature=0.1)
                print("[DEBUG] Calling aggregator.aggregate_analyses...")
                aggregation_result = aggregator.aggregate_analyses(
                    attachment_result, url_result, content_result
                )
                print("[DEBUG] aggregator.aggregate_analyses completed")
                results["aggregation"] = aggregation_result

                if aggregation_result.get("success"):
                    email.confidence_in_legitimacy = aggregation_result.get("confidence_in_legitimacy")
                    # decision will be set by resolve_decision() in Step 3
                    db.commit()
                else:
                    logger.error("Aggregation failed, using fallback decision")
                    aggregation_result = self._create_fallback_aggregation()

            except Exception as e:
                logger.error(f"Aggregation failed: {str(e)}")
                db.rollback()
                aggregation_result = self._create_fallback_aggregation()
                results["aggregation"] = aggregation_result

            # Step 3: Resolve decision via decision_flow
            print("[DEBUG] Starting Step 3/4: Resolving decision...")
            logger.info("Step 3/4: Resolving decision...")
            try:
                print("[DEBUG] Calling resolve_decision...")
                decision_result = resolve_decision(aggregation_result)
                print("[DEBUG] resolve_decision completed")
                results["final_decision"] = {
                    "success": True,
                    "confidence": decision_result.confidence,
                    "decision": decision_result.decision,
                    "status": decision_result.status,
                    "degraded": decision_result.degraded
                }

                # Update email record with decision from resolve_decision
                email.confidence_in_legitimacy = decision_result.confidence
                email.final_decision = decision_result.decision
                email.status = decision_result.status
                email.updated_at = datetime.now(timezone.utc)
                db.commit()

            except Exception as e:
                logger.exception(f"Decision resolution failed: {str(e)}")
                db.rollback()
                # Restore status with its own short-lived session
                self._restore_status_after_failure_sync(email_id, original_status)
                # Propagate the exception - do NOT invent a decision
                raise

            # Step 4: Create summary
            print("[DEBUG] Starting Step 4/4: Creating summary...")
            logger.info("Step 4/4: Creating summary...")
            results["summary"] = self._create_summary(results)
            print("[DEBUG] _create_summary completed")

            return results
        except BaseException as e:
            logger.exception(f"Decision resolution failed for email ID {email_id}: {e}")
            db.rollback()
            self._restore_status_after_failure_sync(email_id, original_status)
            raise
        finally:
            db.close()

    def _run_parallel_analyses_sync(
        self,
        snapshot: SnapshotEmail,
        attachments_list: List[Dict] = None,
        urls_list: List[Dict] = None
    ) -> Tuple[SnapshotEmail, Dict[str, Dict]]:
        """
        Run analyses in parallel using an immutable snapshot.
        Only runs analyzers that have content to analyze.

        This method:
        1. Uses pre-loaded snapshot data (no DB session needed)
        2. Prepares attachments/urls as List[Dict] for analyzers
        3. Runs analyses in parallel based on content availability
        4. Detects content types BEFORE launching to avoid NOT_APPLICABLE

        Args:
            snapshot: Pre-loaded SnapshotEmail with all data
            attachments_list: List of attachment dicts for analyzers
            urls_list: List of URL dicts for analyzers

        Returns:
            Tuple of (snapshot, results_dict)
        """
        # Handle None inputs - convert to empty lists
        if attachments_list is None:
            attachments_list = []
        if urls_list is None:
            urls_list = []

        print(f"[DEBUG] _run_parallel_analyses_sync: starting with {len(attachments_list)} attachments, {len(urls_list)} URLs")

        # Step 1: Detect content types BEFORE launching analyzers
        # This avoids launching analyzers that will return NOT_APPLICABLE
        has_text = bool(snapshot.body or snapshot.subject)
        has_urls = len(urls_list) > 0
        has_attachments = len(attachments_list) > 0

        print(f"[DEBUG] Content detection: has_text={has_text}, has_urls={has_urls}, has_attachments={has_attachments}")

        # Step 2: Create email-like adapter from snapshot for analyzers
        # This avoids passing SQLAlchemy ORM objects to parallel analyses
        print("[DEBUG] Creating EmailLikeSnapshot adapter...")
        email_adapter = EmailLikeSnapshot(snapshot)
        print("[DEBUG] EmailLikeSnapshot adapter created")

        # Step 3: Determine which analyzers to run based on content
        # Only run analyzers that have content to process
        print("[DEBUG] Selecting analyzers based on content...")
        tasks_to_run = []

        def run_attachment_analysis():
            print("[DEBUG] run_attachment_analysis: starting...")
            analyzer = AttachmentAnalyzer(model_path=self.model_path)
            print("[DEBUG] run_attachment_analysis: calling analyze_attachments...")
            try:
                result = analyzer.analyze_attachments(email_adapter, attachments_list)
                print(f"[DEBUG] run_attachment_analysis: analyze_attachments completed with status={result.status.value if hasattr(result, 'status') else 'unknown'}")
                if result.error:
                    print(f"[DEBUG] run_attachment_analysis: ERROR - {result.error}")
                return "attachment", result
            except Exception as e:
                print(f"[DEBUG] run_attachment_analysis: EXCEPTION - {type(e).__name__}: {e}")
                import traceback
                traceback.print_exc()
                return "attachment", BranchResult(status=BranchStatus.ERROR, error=str(e))

        def run_url_analysis():
            print("[DEBUG] run_url_analysis: starting...")
            analyzer = URLAnalyzer(model_path=self.model_path)
            print("[DEBUG] run_url_analysis: calling analyze_urls...")
            try:
                result = analyzer.analyze_urls(email_adapter, urls_list)
                print(f"[DEBUG] run_url_analysis: analyze_urls completed with status={result.status.value if hasattr(result, 'status') else 'unknown'}")
                if result.error:
                    print(f"[DEBUG] run_url_analysis: ERROR - {result.error}")
                return "url", result
            except Exception as e:
                print(f"[DEBUG] run_url_analysis: EXCEPTION - {type(e).__name__}: {e}")
                import traceback
                traceback.print_exc()
                return "url", BranchResult(status=BranchStatus.ERROR, error=str(e))

        def run_content_analysis():
            print("[DEBUG] run_content_analysis: starting...")
            analyzer = ContentAnalyzer(model_path=self.model_path)
            print("[DEBUG] run_content_analysis: calling analyze_content...")
            try:
                result = analyzer.analyze_content(email_adapter)
                print(f"[DEBUG] run_content_analysis: analyze_content completed with status={result.status.value if hasattr(result, 'status') else 'unknown'}")
                if result.error:
                    print(f"[DEBUG] run_content_analysis: ERROR - {result.error}")
                return "content", result
            except Exception as e:
                print(f"[DEBUG] run_content_analysis: EXCEPTION - {type(e).__name__}: {e}")
                import traceback
                traceback.print_exc()
                return "content", BranchResult(status=BranchStatus.ERROR, error=str(e))

        if has_text:
            tasks_to_run.append(("content", run_content_analysis))
        if has_urls:
            tasks_to_run.append(("url", run_url_analysis))
        if has_attachments:
            tasks_to_run.append(("attachment", run_attachment_analysis))

        print(f"[DEBUG] Selected {len(tasks_to_run)} analyzer(s): {[t[0] for t in tasks_to_run]}")

        # Step 4: Run selected analyzers in parallel using ThreadPoolExecutor
        print("[DEBUG] Submitting selected parallel tasks to ThreadPoolExecutor...")
        results: Dict[str, BranchResult] = {}
        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = {
                executor.submit(runner_fn): analysis_name
                for analysis_name, runner_fn in tasks_to_run
            }

            for future in as_completed(futures):
                try:
                    analysis_name, result = future.result()
                    results[analysis_name] = result
                    print(f"[DEBUG] Parallel task '{analysis_name}' completed: status={result.status.value if hasattr(result, 'status') else 'unknown'}")
                except Exception as e:
                    print(f"[DEBUG] Error in parallel task: {e}")
                    analysis_name = futures[future]
                    results[analysis_name] = BranchResult(status=BranchStatus.ERROR, error=str(e))

        # Ensure all three branch names are present in results (even if NOT_APPLICABLE)
        # This maintains the contract of returning exactly the 3 branch names
        for name in BRANCH_NAMES:
            if name not in results:
                results[name] = BranchResult(status=BranchStatus.NOT_APPLICABLE)

        print(f"[DEBUG] _run_parallel_analyses_sync: all parallel tasks completed, {len(results)} results")
        return snapshot, results

    def _create_fallback_aggregation(self) -> Dict[str, Any]:
        """Create fallback aggregation when LLM fails.

        Note: confidence_in_legitimacy is None to avoid inventing a score.
        The degraded flag (set by resolve_decision when success=False) ensures
        AUTO_RELEASE is forbidden and decision defaults to HUMAN_VALIDATION.
        """
        return {
            "success": False,
            "structured_result": None,
            "confidence_in_legitimacy": None,
            "findings": [],
            "coverage_limits": [],
            "branch_errors": [],
            "error": "Fallback aggregation due to LLM error"
        }

    def _create_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Create a summary of the analysis"""
        summary = {
            "overall_status": "PENDING",
            "confidence_in_legitimacy": None,
            "risk_score": None,
            "final_decision": None,
            "analysis_complete": False,
            "aggregation": {},
            "findings": [],
            "coverage_limits": []
        }

        # Get final confidence and decision
        aggregation = results.get("aggregation", {})
        final_decision = results.get("final_decision", {})

        # Copy aggregation data for traceability
        summary["aggregation"] = aggregation.copy()

        # Extract findings and coverage_limits from aggregation if present
        summary["findings"] = aggregation.get("findings", [])
        summary["coverage_limits"] = aggregation.get("coverage_limits", [])

        if aggregation.get("success") or aggregation.get("confidence_in_legitimacy") is not None:
            confidence = aggregation.get("confidence_in_legitimacy")
            summary["confidence_in_legitimacy"] = confidence
            summary["final_decision"] = aggregation.get("final_decision")

            # Calculate risk_score from confidence_in_legitimacy (contract: risk = 1 - confidence)
            if confidence is not None:
                summary["risk_score"] = 1.0 - confidence

        # Determine overall status from final_decision (more reliable source)
        decision = final_decision.get("decision")
        if decision == "AUTO_RELEASE":
            summary["overall_status"] = "ALLOWED"
            summary["analysis_complete"] = True
        elif decision == "QUARANTINE":
            summary["overall_status"] = "QUARANTINED"
            summary["analysis_complete"] = True
        elif decision == "HUMAN_VALIDATION":
            summary["overall_status"] = "PENDING_REVIEW"
        else:
            summary["overall_status"] = "INCOMPLETE"

        return summary

    # ============================================================================
    # ASYNC ORCHESTRATION - T11-c
    # ============================================================================

    async def _run_branch_async(
        self,
        analysis_name: str,
        email_adapter: EmailLikeSnapshot,
        attachments_list: List[Dict] = None,
        urls_list: List[Dict] = None,
        timeout: float = 60.0,
        shutdown_event: Optional[threading.Event] = None,
        branch_event: Optional[threading.Event] = None
    ) -> Tuple[str, BranchResult]:
        """
        Run a single analysis branch asynchronously with soft timeout.

        Uses a dedicated ThreadPoolExecutor to run blocking LLM calls.
        The soft timeout (timeout) is a waiting limit - the thread may continue running.

        Args:
            analysis_name: "attachment", "url", or "content"
            email_adapter: EmailLikeSnapshot for duck-typed email access
            attachments_list: List[Dict] for attachment analysis (may be empty)
            urls_list: List[Dict] for URL analysis (may be empty)
            timeout: Soft timeout in seconds (default 60)
            shutdown_event: Global event to signal shutdown (optional, uses global if None)
            branch_event: Branch-specific event to signal local abandonment (optional)

        Returns:
            Tuple of (analysis_name, BranchResult)

        IMPORTANT: If timeout occurs, the result is BranchResult(TIMEOUT).
                   The thread may still be running in the background.

        THREAD TRACKING:
        - Futures are tracked globally via _tracked_futures
        - add_done_callback retrieves late results/exceptions
        - Result tardif never modifies email, status, decision
        - Soft timeout signals abandonment, cancels pending work only
        """
        # Handle None inputs - convert to empty lists
        if attachments_list is None:
            attachments_list = []
        if urls_list is None:
            urls_list = []

        if shutdown_event is None:
            shutdown_event = _get_global_shutdown_event()

        # Per-branch abandonment event for soft timeout handling
        if branch_event is None:
            branch_event = threading.Event()

        # Event to signal that analysis has actually started (race condition protection)
        # Set inside the critical section after acquiring semaphore and checking events
        analysis_started_event = threading.Event()

        # Lock to protect the critical section between start check and analysis start
        # This prevents race condition between abandon and start
        start_lock = threading.Lock()

        # Track the task to ensure it runs to completion even on timeout
        tracked_task = None

        # Worker function that acquires semaphore, runs analysis, releases semaphore
        def _worker():
            """Worker that acquires semaphore, runs analysis, releases semaphore."""
            semaphore = _get_worker_semaphore()

            # Interruptible semaphore acquisition with periodic shutdown check
            # This prevents executor saturation by not blocking threads indefinitely
            acquired = False
            while not (shutdown_event.is_set() or branch_event.is_set()):
                # Try to acquire with short non-blocking check, then wait with event check
                acquired = semaphore.acquire(blocking=False)
                if acquired:
                    break
                # Wait a bit before retrying, checking for abandonment
                import time
                time.sleep(0.01)  # 10ms check interval

            # If shutdown or branch abandon was signaled during wait, fail gracefully
            if shutdown_event.is_set() or branch_event.is_set():
                if acquired:
                    semaphore.release()
                logger.debug(f"{analysis_name} task abandoned during semaphore wait")
                raise concurrent.futures.CancelledError("Task abandoned during semaphore wait")

            if not acquired:
                # This shouldn't happen but handle gracefully
                logger.debug(f"{analysis_name} could not acquire semaphore slot")
                raise concurrent.futures.CancelledError("Could not acquire semaphore slot")

            # Critical section: verify start and mark analysis as started
            # Acquire start_lock to protect against concurrent abandon
            try:
                with start_lock:
                    # Check shutdown/abandon one more time inside the critical section
                    if shutdown_event.is_set() or branch_event.is_set():
                        logger.debug(f"{analysis_name} task abandoned at start check")
                        raise concurrent.futures.CancelledError("Task abandoned at start check")

                    # Mark that analysis has started
                    analysis_started_event.set()

                # Run the actual analysis OUTSIDE the start_lock
                # This allows the timeout handler to acquire start_lock to signal abandonment
                if analysis_name == "attachment":
                    analyzer = AttachmentAnalyzer(model_path=self.model_path)
                    result = analyzer.analyze_attachments(email_adapter, attachments_list)
                elif analysis_name == "url":
                    analyzer = URLAnalyzer(model_path=self.model_path)
                    result = analyzer.analyze_urls(email_adapter, urls_list)
                elif analysis_name == "content":
                    analyzer = ContentAnalyzer(model_path=self.model_path)
                    result = analyzer.analyze_content(email_adapter)
                else:
                    result = BranchResult(status=BranchStatus.ERROR, error=f"Unknown analysis: {analysis_name}")
                return result
            finally:
                # Always release the slot, even on timeout/error
                # This ensures we never leak semaphore slots
                semaphore.release()

        # Submit worker to executor and convert future to async awaitable
        import concurrent.futures
        executor = _get_worker_executor()
        future = executor.submit(_worker)
        tracked_task = asyncio.wrap_future(future)

        # Add to global tracking set BEFORE using the task
        _track_future(future)

        # Add done callback to retrieve late results/exceptions
        # Callbacks may execute in worker thread, so use thread-safe operations
        def _on_done(f: Any) -> None:
            """Callback to handle late results (runs in worker thread)."""
            try:
                # This callback runs in worker thread - do NOT manipulate asyncio objects
                # Simply retrieve and log any late result/exception
                result = f.result()
                logger.debug(f"{analysis_name} late result retrieved: {type(result).__name__}")
            except concurrent.futures.CancelledError:
                # Task was cancelled - check if it was due to abandonment
                if branch_event.is_set():
                    logger.debug(f"{analysis_name} task cancelled due to branch abandon")
                elif shutdown_event.is_set():
                    logger.debug(f"{analysis_name} task cancelled due to global shutdown")
                # Don't log as error - this is expected during shutdown
            except Exception as e:
                # Late exception - log but don't modify anything
                logger.warning(f"{analysis_name} late exception: {type(e).__name__}: {e}")
            finally:
                # Clean up tracking exactly once when the future is truly done
                _untrack_future(f)

        future.add_done_callback(_on_done)

        # Use shield to protect the task from cancellation during timeout
        # The worker thread continues running even after timeout
        try:
            result = await asyncio.wait_for(asyncio.shield(tracked_task), timeout=timeout)
            return (analysis_name, result)
        except asyncio.TimeoutError:
            logger.warning(f"{analysis_name} analysis timed out after {timeout}s")
            # Signal branch abandon to stop pending work (workers still waiting for semaphore)
            # Use start_lock to protect the check of analysis_started_event
            with start_lock:
                branch_event.set()
                started = analysis_started_event.is_set()
            # Check if the worker has already started running
            # If not started, we can attempt to cancel
            # If started, it will complete and release the semaphore in its finally
            if not started:
                # Worker hasn't started yet, try to cancel the future
                if not future.done():
                    try:
                        future.cancel()
                    except Exception:
                        pass  # Cancel may fail if already running
            # Return timeout result immediately without waiting for thread
            return (analysis_name, BranchResult(status=BranchStatus.TIMEOUT, error=f"Timeout after {timeout}s"))
        except asyncio.CancelledError as e:
            logger.debug(f"{analysis_name} task cancelled: {e}")
            # Task was cancelled externally, not by timeout
            # Signal abandonment and check if worker started using start_lock
            with start_lock:
                branch_event.set()
                started = analysis_started_event.is_set()
                if not started:
                    # Worker hasn't started yet, cancel it
                    if not future.done():
                        try:
                            future.cancel()
                        except Exception:
                            pass
            # Propagate the cancellation - do NOT convert to BranchResult
            raise
        except Exception as e:
            logger.error(f"Error in {analysis_name} analysis: {e}")
            return (analysis_name, BranchResult(status=BranchStatus.ERROR, error=str(e)))

    async def _run_parallel_analyses_async(
        self,
        snapshot: SnapshotEmail,
        attachments_list: List[Dict] = None,
        urls_list: List[Dict] = None,
        branch_timeout: float = 360.0
    ) -> Tuple[SnapshotEmail, Dict[str, BranchResult]]:
        """
        Run analyses in parallel using asyncio with immutable snapshot.
        Only runs analyzers that have content to analyze.

        This async method:
        1. Uses pre-loaded snapshot data (no DB session needed)
        2. Prepares attachments/urls as List[Dict] for analyzers
        3. Runs analyses in parallel based on content availability
        4. Detects content types BEFORE launching to avoid NOT_APPLICABLE
        5. Handles soft timeout for each branch (branch_timeout)
        6. Does NOT modify email ORM - persistance is for T11-d

        Args:
            snapshot: Pre-loaded SnapshotEmail with all data
            attachments_list: List of attachment dicts for analyzers
            urls_list: List of URL dicts for analyzers
            branch_timeout: Timeout per analysis branch (default 60s)

        Returns:
            Tuple of (snapshot, results_dict)
        """
        # Handle None inputs - convert to empty lists
        if attachments_list is None:
            attachments_list = []
        if urls_list is None:
            urls_list = []

        # Step 1: Detect content types BEFORE launching analyzers
        # This avoids launching analyzers that will return NOT_APPLICABLE
        has_text = bool(snapshot.body or snapshot.subject)
        has_urls = len(urls_list) > 0
        has_attachments = len(attachments_list) > 0

        print(f"[DEBUG] _run_parallel_analyses_async: Content detection: has_text={has_text}, has_urls={has_urls}, has_attachments={has_attachments}")

        # Step 2: Create email-like adapter from snapshot for analyzers
        email_adapter = EmailLikeSnapshot(snapshot)

        # Step 3: Determine which analyzers to run based on content
        # Only run analyzers that have content to process
        branches_to_run = []
        if has_text:
            branches_to_run.append("content")
        if has_urls:
            branches_to_run.append("url")
        if has_attachments:
            branches_to_run.append("attachment")

        print(f"[DEBUG] _run_parallel_analyses_async: Selected {len(branches_to_run)} analyzer(s): {branches_to_run}")

        # Step 4: Run selected analyses in parallel using asyncio.gather
        # return_exceptions=True ensures all branches complete, even if some fail
        # branch_timeout is passed to each branch for proper timeout handling
        gather_args = []
        for branch_name in branches_to_run:
            if branch_name == "attachment":
                gather_args.append(
                    self._run_branch_async("attachment", email_adapter, attachments_list, urls_list, timeout=branch_timeout)
                )
            elif branch_name == "url":
                gather_args.append(
                    self._run_branch_async("url", email_adapter, attachments_list, urls_list, timeout=branch_timeout)
                )
            elif branch_name == "content":
                gather_args.append(
                    self._run_branch_async("content", email_adapter, attachments_list, urls_list, timeout=branch_timeout)
                )

        results = await asyncio.gather(*gather_args, return_exceptions=True)

        # Process results using _normalize_branch_results
        # Pass the actual branches that ran, then fill missing with NOT_APPLICABLE
        parallel_results = _normalize_branch_results(tuple(branches_to_run), results)

        # Ensure all three branch names are present in results (even if NOT_APPLICABLE)
        # This maintains the contract of returning exactly the 3 branch names
        for name in BRANCH_NAMES:
            if name not in parallel_results:
                parallel_results[name] = BranchResult(status=BranchStatus.NOT_APPLICABLE)

        return snapshot, parallel_results

    async def _aggregate_async(
        self,
        attachment_result: BranchResult,
        url_result: BranchResult,
        content_result: BranchResult,
        timeout: float = 60.0,
        shutdown_event: Optional[threading.Event] = None,
        aggregation_event: Optional[threading.Event] = None
    ) -> Dict[str, Any]:
        """
        Aggregate three BranchResults asynchronously using LLM.

        Args:
            attachment_result: BranchResult from attachment analysis
            url_result: BranchResult from URL analysis
            content_result: BranchResult from content analysis
            timeout: Soft timeout for aggregation
            shutdown_event: Global event to signal shutdown (optional, uses global if None)
            aggregation_event: Event to signal local abandonment (optional)

        Returns:
            Aggregation result dict

        IMPORTANT: If timeout occurs, returns degraded result immediately.
                   The aggregation thread may still be running in the background.
                   Late results are logged but ignored (not modifying DB/email state).

        AGGREGATOR TRACKING:
        - Futures are tracked globally via _tracked_futures
        - add_done_callback retrieves late results/exceptions
        - Result tardif never modifies email, status, decision
        - Soft timeout signals abandonment, cancels pending work only
        - Returns T9-degraded result if timeout before LLM call completes
        """
        if shutdown_event is None:
            shutdown_event = _get_global_shutdown_event()

        # Per-aggregator abandonment event for soft timeout handling
        if aggregation_event is None:
            aggregation_event = threading.Event()

        # Event to signal that aggregation has actually started (race condition protection)
        # Set inside the critical section after acquiring semaphore and checking events
        aggregation_started_event = threading.Event()

        # Lock to protect the critical section between start check and aggregation start
        # This prevents race condition between abandon and start
        agg_start_lock = threading.Lock()

        tracked_task = None

        def _aggregate_worker():
            """Worker that acquires semaphore, runs aggregation, releases semaphore."""
            semaphore = _get_worker_semaphore()

            # Interruptible semaphore acquisition with periodic shutdown check
            acquired = False
            while not (shutdown_event.is_set() or aggregation_event.is_set()):
                acquired = semaphore.acquire(blocking=False)
                if acquired:
                    break
                # Wait a bit before retrying, checking for abandonment
                import time
                time.sleep(0.01)  # 10ms check interval

            # If shutdown or local abandon was signaled during wait, fail gracefully
            if shutdown_event.is_set() or aggregation_event.is_set():
                if acquired:
                    semaphore.release()
                logger.debug("Aggregation task abandoned during semaphore wait")
                raise concurrent.futures.CancelledError("Aggregation abandoned during semaphore wait")

            if not acquired:
                logger.debug("Aggregation could not acquire semaphore slot")
                raise concurrent.futures.CancelledError("Aggregation could not acquire semaphore slot")

            # Critical section: verify start and mark aggregation as started
            # Use agg_start_lock to protect against concurrent abandon
            try:
                with agg_start_lock:
                    # Check shutdown/abandon one more time inside the critical section
                    if shutdown_event.is_set() or aggregation_event.is_set():
                        logger.debug("Aggregation task abandoned at start check")
                        raise concurrent.futures.CancelledError("Aggregation abandoned at start check")

                    # Mark that aggregation has started
                    aggregation_started_event.set()

                # Run the actual aggregation OUTSIDE the agg_start_lock
                # This allows the timeout handler to acquire agg_start_lock to signal abandonment
                result = aggregate_analyses(
                    attachment_result,
                    url_result,
                    content_result,
                    temperature=0.1
                )
                return result
            finally:
                # Always release the slot, even on timeout/error
                semaphore.release()

        try:
            # Submit to dedicated executor
            executor = _get_worker_executor()
            future = executor.submit(_aggregate_worker)

            # Convert future to async awaitable without create_task wrapper
            import concurrent.futures
            tracked_task = asyncio.wrap_future(future)

            # Add to global tracking set BEFORE using the task
            _track_future(future)

            # Add done callback to retrieve late results/exceptions
            def _agg_on_done(f: Any) -> None:
                """Callback to handle late results (runs in worker thread)."""
                try:
                    result = f.result()
                    logger.debug(f"Aggregation late result retrieved: {type(result).__name__}")
                except concurrent.futures.CancelledError:
                    # Task was cancelled - check if it was due to abandonment
                    if aggregation_event.is_set():
                        logger.debug("Aggregation task cancelled due to local abandon")
                    elif shutdown_event.is_set():
                        logger.debug("Aggregation task cancelled due to global shutdown")
                except Exception as e:
                    # Late exception - log but don't modify anything
                    logger.warning(f"Aggregation late exception: {type(e).__name__}: {e}")
                finally:
                    # Clean up tracking exactly once when the future is truly done
                    _untrack_future(f)

            future.add_done_callback(_agg_on_done)

            # Use shield to protect the task from external cancellation during timeout
            # External CancelledError signals abandonment, TimeoutError signals soft timeout
            try:
                result = await asyncio.wait_for(asyncio.shield(tracked_task), timeout=timeout)
                return result
            except asyncio.TimeoutError:
                logger.warning("Aggregation timed out")
                # Signal local abandon to stop pending work
                # Use agg_start_lock to protect the check of aggregation_started_event
                with agg_start_lock:
                    aggregation_event.set()
                    started = aggregation_started_event.is_set()
                # Check if the worker has already started running
                if not started:
                    # Worker hasn't started yet, try to cancel the future
                    if not future.done():
                        try:
                            future.cancel()
                        except Exception:
                            pass  # Cancel may fail if already running
                # Return degraded result immediately - T9 contract
                return {
                    "success": False,
                    "degraded": True,
                    "confidence_in_legitimacy": None,
                    "findings": [],
                    "coverage_limits": [],
                    "branch_errors": [],
                    "structured_result": None,
                    "error": f"Aggregation timeout after {timeout}s"
                }
            except asyncio.CancelledError as e:
                logger.debug(f"Aggregation task cancelled: {e}")
                # Task was cancelled externally - this is abandonment, not timeout
                # Signal the abandonment and check if worker started using agg_start_lock
                with agg_start_lock:
                    aggregation_event.set()
                    started = aggregation_started_event.is_set()
                    if not started:
                        # Worker hasn't started yet, cancel it
                        if not future.done():
                            try:
                                future.cancel()
                            except Exception:
                                pass
                # Propagate the cancellation - do NOT convert to degraded result
                raise
        except concurrent.futures.CancelledError as e:
            logger.debug(f"Aggregation worker cancelled: {e}")
            return {
                "success": False,
                "degraded": True,
                "confidence_in_legitimacy": None,
                "findings": [],
                "coverage_limits": [],
                "branch_errors": [],
                "structured_result": None,
                "error": f"Cancelled: {e}"
            }
        except Exception as e:
            logger.error(f"Aggregation error: {e}")
            return {
                "success": False,
                "degraded": True,
                "confidence_in_legitimacy": None,
                "findings": [],
                "coverage_limits": [],
                "branch_errors": [],
                "structured_result": None,
                "error": str(e)
            }

    async def _restore_status_after_failure(self, email_id: int, original_status: Optional[str]) -> None:
        """
        Restore email status after a failure.
        Uses a short-lived session to avoid interfering with the main transaction.

        Args:
            email_id: Email ID to restore
            original_status: Status to restore (None if status was never set to ANALYZING)
        """
        error_db = SessionLocal()
        try:
            email_to_restore = error_db.query(Email).filter_by(id=email_id).first()
            if email_to_restore and email_to_restore.status == "ANALYZING":
                if original_status is not None:
                    email_to_restore.status = original_status
                else:
                    # If original_status is None, set to NEW (default for unanalyzed)
                    email_to_restore.status = "NEW"
                error_db.commit()
                logger.info(f"Restored email ID {email_id} status to {email_to_restore.status} after error")
        except Exception as restore_error:
            logger.error(f"Failed to restore status for email ID {email_id}: {restore_error}")
            # Rollback the restore attempt
            error_db.rollback()
        finally:
            error_db.close()

    async def analyze_single_email_async(
        self,
        email_id: int,
        branch_timeout: float = 360.0,
        aggregation_timeout: float = 360.0
    ) -> Dict[str, Any]:
        """
        Asynchronous version of analyze_single_email with full T11-c orchestration.

        Workflow:
        1. Create immutable snapshot (no DB modification yet)
        2. Run three analyses in parallel with asyncio.gather
        3. Aggregate results with asyncio.to_thread
        4. Resolve decision via resolve_decision
        5. Create summary
        6. PERSISTENCE HANDLED IN T11-d (not in this method)

        Args:
            email_id: Email ID to analyze
            branch_timeout: Timeout per analysis branch (default 60s)
            aggregation_timeout: Timeout for aggregation (default 60s)

        Returns:
            Dict with analysis results (email ORM not modified)
        """
        logger.info(f"Starting async parallel analysis for email ID: {email_id}")

        # Create a short-lived session for this analysis
        db = SessionLocal()
        # Initialize to None to avoid UnboundLocalError if exception occurs before status is set
        original_status: Optional[str] = None
        try:
            # Step 1: Get email from DB (read-only for snapshot)
            email = db.query(Email).filter_by(id=email_id).first()
            if not email:
                return {"success": False, "error": "Email not found"}

            # Save the original status BEFORE changing to ANALYZING
            # This will be used to restore if an exception occurs during analysis
            original_status = email.status

            # Update status to ANALYZING
            email.status = "ANALYZING"
            db.commit()

            results = {
                "email_id": email_id,
                "subject": email.subject,
                "sender": email.sender_email,
                "body": email.body,
                "body_html": email.body_html,
                "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
                "parallel_analyses": {},
                "aggregation": {},
                "decision": None,
                "final_decision": {},
                "status": None
            }

            # Step 2: Load snapshot data with a short-lived session
            # This ensures the session is closed BEFORE parallel analyses start
            logger.info("Step 1/4: Loading snapshot data...")
            snapshot, attachments_list, urls_list = self._load_snapshot_data(db, email_id)

            # Now start parallel analyses with NO DB session held
            logger.info("Step 1/4: Running three analyses in parallel...")
            snapshot, parallel_results = await self._run_parallel_analyses_async(
                snapshot, attachments_list, urls_list, branch_timeout=branch_timeout
            )

            results["parallel_analyses"] = parallel_results

            # Store snapshot for potential future use (e.g., audit trail)
            results["snapshot"] = {
                "email_id": snapshot.id,
                "attachments_count": len(snapshot.attachments),
                "urls_count": len(snapshot.urls),
            }

            # Check if any analysis failed using helper
            failed_analyses = _failed_branches(parallel_results)
            if failed_analyses:
                logger.warning(f"Some analyses failed: {failed_analyses}")

            # Step 3: Aggregate results using LLM with aggregation_timeout
            logger.info("Step 2/4: Aggregating analysis results...")
            attachment_result = parallel_results.get("attachment", BranchResult(status=BranchStatus.ERROR, error="branch missing"))
            url_result = parallel_results.get("url", BranchResult(status=BranchStatus.ERROR, error="branch missing"))
            content_result = parallel_results.get("content", BranchResult(status=BranchStatus.ERROR, error="branch missing"))

            aggregation_result = await self._aggregate_async(
                attachment_result, url_result, content_result,
                timeout=aggregation_timeout
            )
            results["aggregation"] = aggregation_result

            # Step 4: Resolve decision via decision_flow
            logger.info("Step 3/4: Resolving decision...")
            decision_result = resolve_decision(aggregation_result)

            # Convert DecisionResult to dict for JSON compatibility
            # This ensures results["decision"] is serializable
            results["decision"] = {
                "decision": decision_result.decision,
                "status": decision_result.status,
                "degraded": decision_result.degraded,
                "confidence": decision_result.confidence
            }

            # Convert DecisionResult to dict for final_decision
            results["final_decision"] = {
                "success": True,
                "confidence": decision_result.confidence,
                "decision": decision_result.decision,
                "status": decision_result.status,
                "degraded": decision_result.degraded
            }

            # Step 5: Create summary (uses decision_result)
            logger.info("Step 4/4: Creating summary...")
            results["summary"] = self._create_summary_from_decision(results, decision_result)

            return results
        except BaseException as e:
            # Exception is logged by logger.exception below
            logger.exception(f"Analysis failed for email ID {email_id}: {e}")
            # Perform rollback on the main session before attempting to restore status
            try:
                db.rollback()
            except Exception as rollback_error:
                logger.error(f"Failed to rollback main session: {rollback_error}")
            # Use helper to restore status with its own short-lived session
            await self._restore_status_after_failure(email_id, original_status)
            raise
        finally:
            db.close()

    def _create_summary_from_decision(
        self,
        results: Dict[str, Any],
        decision_result: "DecisionResult"
    ) -> Dict[str, Any]:
        """Create a summary of the analysis using DecisionResult."""
        summary = {
            "overall_status": None,
            "confidence_in_legitimacy": decision_result.confidence,
            "risk_score": None,
            "final_decision": decision_result.decision,
            "analysis_complete": False,
            "degraded": decision_result.degraded,
            "aggregation": {},
            "findings": [],
            "coverage_limits": []
        }

        # Get aggregation data from results for traceability
        aggregation = results.get("aggregation", {})
        summary["aggregation"] = aggregation.copy()
        summary["findings"] = aggregation.get("findings", [])
        summary["coverage_limits"] = aggregation.get("coverage_limits", [])

        # Set confidence and calculate risk_score
        confidence = decision_result.confidence
        summary["confidence_in_legitimacy"] = confidence
        if confidence is not None:
            summary["risk_score"] = 1.0 - confidence

        # Determine overall status from decision (using decision_result directly, not mapping status again)
        if decision_result.decision == "AUTO_RELEASE":
            summary["overall_status"] = "ALLOWED"
            summary["analysis_complete"] = True
        elif decision_result.decision == "QUARANTINE":
            summary["overall_status"] = "QUARANTINED"
            summary["analysis_complete"] = True
        elif decision_result.decision == "HUMAN_VALIDATION":
            summary["overall_status"] = "PENDING_REVIEW"
        else:
            summary["overall_status"] = "INCOMPLETE"

        return summary

    def _load_snapshot_data(self, db: SessionLocal, email_id: int) -> Tuple[SnapshotEmail, List[Dict], List[Dict]]:
        """
        Load email snapshot data with a short-lived session.
        This method:
        1. Queries the email, attachments, and URLs
        2. Creates an immutable snapshot
        3. Returns snapshot + attachments/urls as dicts
        4. Closes the session in a finally block

        This ensures the DB session is closed BEFORE parallel analyses start,
        satisfying the requirement that no session is passed to workers.

        Args:
            db: Active database session
            email_id: Email ID to load

        Returns:
            Tuple of (snapshot, attachments_list, urls_list)

        Raises:
            ValueError: If email not found
        """
        try:
            email = db.query(Email).filter_by(id=email_id).first()
            if not email:
                raise ValueError(f"Email with id {email_id} not found")

            # Get all related data from ORM (while session is valid)
            attachments = db.query(Attachment).filter_by(email_id=email.id).all()
            urls = db.query(Url).filter_by(email_id=email.id).all()

            # Create immutable snapshot from ORM objects
            snapshot = create_email_snapshot(email, attachments, urls)

            # Prepare attachments/urls as List[Dict] for analyzers
            attachments_list = [
                {
                    "id": a.id,
                    "email_id": a.email_id,
                    "filename": a.filename,
                    "content_type": a.content_type,
                    "size_bytes": a.size_bytes,
                    "download_url": a.download_url,
                    "data_base64": a.data_base64,
                    "file_path": a.file_path,
                    "content_id": a.content_id,
                    "is_inline": a.is_inline,
                    "is_downloaded": a.is_downloaded,
                    "download_error": a.download_error,
                    "local_path": a.local_path,
                    "scanned": a.scanned,
                    "scan_result": a.scanned,
                    "malicious": a.malicious,
                    "created_at": a.created_at,
                    "downloaded_at": a.downloaded_at,
                }
                for a in snapshot.attachments
            ]

            urls_list = [
                {
                    "id": u.id,
                    "email_id": u.email_id,
                    "url": u.url,
                    "url_hash": u.url_hash,
                    "title": u.title,
                    "page_content": u.page_content,
                    "is_downloaded": u.is_downloaded,
                    "download_error": u.download_error,
                    "http_status": u.http_status,
                    "content_type": u.content_type,
                    "safe": u.safe,
                    "scan_result": u.scan_result,
                    "malicious": u.malicious,
                    "created_at": u.created_at,
                    "downloaded_at": u.downloaded_at,
                }
                for u in snapshot.urls
            ]

            return snapshot, attachments_list, urls_list
        finally:
            db.close()

    def close(self):
        """Clean up resources - no-op since each analysis creates its own session"""
        # No persistent DB session to close
        pass


def analyze_last_unread_email(
    model_path: str = None
) -> Optional[Dict[str, Any]]:
    """
    Analyze the last unread email only.
    Returns the analysis result dict or None if no unread email.
    """
    analyzer = EmailAnalyzer(model_path=model_path)

    db = SessionLocal()
    try:
        # Get the last unread email (most recent one with status NEW)
        email = db.query(Email).filter(
            Email.status.in_(["NEW", "ANALYZING"])
        ).order_by(Email.received_at.desc()).first()

        if not email:
            logger.info("No unread emails to analyze")
            return None

        logger.info(f"Found last unread email to analyze: {email.subject}")

        # Analyze the email
        result = analyzer.analyze_single_email(email.id)

        # Print formatted summary
        formatted = format_result(result, concise=True)
        print(formatted)

        return result

    finally:
        db.close()
        analyzer.close()


def analyze_emails(
    email_ids: List[int] = None,
    model_path: str = None,
    max_emails: int = 5
) -> List[Dict[str, Any]]:
    """
    Analyze multiple emails (deprecated: use analyze_last_unread_email for single email)
    If email_ids not provided, analyzes the most recent unanalyzed emails
    """
    logger.warning("analyze_emails is deprecated. Use analyze_last_unread_email for single email analysis.")
    analyzer = EmailAnalyzer(model_path=model_path)
    results = []

    try:
        db = SessionLocal()
        try:
            if not email_ids:
                # Get unanalyzed emails
                emails = db.query(Email).filter(
                    Email.status.in_(["NEW", "ANALYZING"])
                ).order_by(Email.received_at.desc()).limit(max_emails).all()
            else:
                emails = db.query(Email).filter(Email.id.in_(email_ids)).all()

            if not emails:
                logger.info("No emails to analyze")
                return []

            logger.info(f"Found {len(emails)} email(s) to analyze")

            # Extract email IDs for analysis
            email_ids_to_analyze = [email.id for email in emails]

        finally:
            # Close the listing session BEFORE starting analyses
            # This satisfies requirement A: session closed before workers run
            db.close()

        # Analyze each email (each creates its own session)
        for email_id in email_ids_to_analyze:
            result = analyzer.analyze_single_email(email_id)
            results.append(result)

            # Print formatted summary
            formatted = format_result(result, concise=True)
            print(formatted)

    finally:
        analyzer.close()

    return results


def analyze_recent_emails(max_emails: int = 5, model_path: str = None) -> List[Dict[str, Any]]:
    """Convenience function to analyze recent unanalyzed emails (deprecated: use analyze_last_unread_email)"""
    logger.warning("analyze_recent_emails is deprecated. Use analyze_last_unread_email for single email analysis.")
    return analyze_emails(model_path=model_path, max_emails=max_emails)


def get_analysis_log(log_id: int) -> Optional[Dict[str, Any]]:
    """Get a specific analysis log by ID"""
    db = SessionLocal()
    try:
        log = db.query(AnalysisLog).filter_by(id=log_id).first()
        if log:
            return {
                "log_id": log.id,
                "email_id": log.email_id,
                "analysis_type": log.analysis_type,
                "result": log.result,
                "score_contributions": log.score_contributions,
                "created_at": log.created_at.isoformat() if log.created_at else None
            }
    finally:
        db.close()
    return None


def get_email_analysis_history(email_id: int) -> List[Dict[str, Any]]:
    """Get all analysis logs for a specific email"""
    db = SessionLocal()
    try:
        logs = db.query(AnalysisLog).filter_by(
            email_id=email_id
        ).order_by(AnalysisLog.created_at.desc()).all()

        return [{
            "log_id": log.id,
            "email_id": log.email_id,
            "analysis_type": log.analysis_type,
            "result": log.result,
            "score_contributions": log.score_contributions,
            "created_at": log.created_at.isoformat() if log.created_at else None
        } for log in logs]
    finally:
        db.close()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Email Analyzer - Complete Analysis Pipeline")
    parser.add_argument("--email-id", type=int, help="Specific email ID to analyze")
    parser.add_argument("--max-emails", type=int, default=5, help="Maximum emails to analyze")
    parser.add_argument("--model-path", type=str, default="C:/Users/wesslati.khaled/.cache/huggingface/hub/models--Qwen--Qwen2.5-1.5B/snapshots/8faed761d45a263340a0528343f099c05c9a4323",
                       help="Path to Qwen model")
    parser.add_argument("--list", action="store_true", help="List emails in database")

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    print("=" * 60)
    print("Email Analyzer - Complete Analysis Pipeline")
    print("=" * 60)

    # Initialize database
    print("\nInitializing database...")
    init_db()
    print("Database initialized.")

    # List emails
    if args.list:
        db = SessionLocal()
        try:
            emails = db.query(Email).order_by(Email.received_at.desc()).limit(10).all()
            print("\nRecent emails in database:")
            print("-" * 40)
            for email in emails:
                print(f"ID: {email.id} | Status: {email.status} | {email.subject}")
                print(f"   From: {email.sender_email}")
        finally:
            db.close()
        sys.exit(0)

    # Analyze emails
    print("\nStarting analysis...")

    if args.email_id:
        analyzer = EmailAnalyzer()
        try:
            result = analyzer.analyze_single_email(args.email_id)

            # Display formatted report
            print("\n" + "=" * 70)
            print("EMAIL SECURITY ANALYSIS REPORT".center(70))
            print("=" * 70)
            formatted = format_result(result, concise=True)
            print(formatted)

        finally:
            analyzer.close()
    else:
        results = analyze_emails(max_emails=args.max_emails)
        print("\n" + "=" * 60)
        print("ANALYSIS COMPLETE")
        print("=" * 60)
        print(f"Analyzed {len(results)} email(s)")
        for result in results:
            summary = result.get("summary", {})
            print(f"\nEmail '{result.get('subject', 'Unknown')}':")
            print(f"  - Status: {summary.get('overall_status')}")
            print(f"  - Confidence: {summary.get('confidence_in_legitimacy')}")
            print(f"  - Decision: {summary.get('final_decision')}")

    print("\n" + "=" * 60)


# ============================================================================
# SYNC/ASYNC COMPATIBILITY - T11-c
# ============================================================================

def run_sync(coro_factory: Callable[[], Awaitable[Any]]) -> Any:
    """
    Run an async coroutine factory synchronously.

    This function detects if an event loop is already running and either:
    - Creates a new event loop if none exists (standard case)
    - Raises RuntimeError if already inside an event loop (must use async API)

    The coroutine factory is a callable that returns a coroutine, not a coroutine
    itself. This ensures proper async context handling.

    Args:
        coro_factory: A callable that returns a coroutine object

    Returns:
        The result of the coroutine

    Raises:
        RuntimeError: If an event loop is already running

    Note:
        When called from synchronous code, this function creates a new event loop
        and runs the coroutine. Under Python 3.12, asyncio.run waits for the default
        executor to shut down (up to 300 seconds), after which it continues with a warning.
        Late-terminating threads can therefore delay the return and also the process termination;
        no immediate return is guaranteed after a soft timeout.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        # No event loop running - create one and run the coroutine
        # This is the standard synchronous case
        return asyncio.run(coro_factory())
    raise RuntimeError("An event loop is already running. Use the async API.")


async def analyze_single_email_async(
    email_id: int,
    model_path: str = None,
    branch_timeout: float = 360.0,
    aggregation_timeout: float = 360.0
) -> Dict[str, Any]:
    """
    Async convenience function to analyze a single email.

    This is a wrapper that:
    1. Creates an EmailAnalyzer
    2. Calls analyze_single_email_async on the analyzer
    3. Properly cleans up resources

    Args:
        email_id: Email ID to analyze
        model_path: Path to LLM model (optional)
        branch_timeout: Timeout per analysis branch (default 60s)
        aggregation_timeout: Timeout for aggregation (default 60s)

    Returns:
        Dict with analysis results
    """
    analyzer = EmailAnalyzer(model_path=model_path)
    try:
        return await analyzer.analyze_single_email_async(
            email_id,
            branch_timeout=branch_timeout,
            aggregation_timeout=aggregation_timeout
        )
    finally:
        analyzer.close()


def analyze_single_email_sync(email_id: int, model_path: str = None) -> Dict[str, Any]:
    """
    Synchronous convenience function to analyze a single email.

    This function provides a synchronous API for environments that don't
    use asyncio directly. It uses run_sync internally.

    Args:
        email_id: Email ID to analyze
        model_path: Path to LLM model (optional)

    Returns:
        Dict with analysis results
    """
    return run_sync(lambda: analyze_single_email_async(email_id, model_path))


async def analyze_emails_async(
    email_ids: List[int] = None,
    model_path: str = None,
    max_emails: int = 5,
    branch_timeout: float = 360.0,
    aggregation_timeout: float = 360.0
) -> List[Dict[str, Any]]:
    """
    Asynchronous version of analyze_emails for bulk email analysis.

    This function analyzes multiple emails concurrently using async.

    Args:
        email_ids: List of email IDs to analyze (None = most recent unanalyzed)
        model_path: Path to LLM model (optional)
        max_emails: Maximum emails to analyze (default 5)
        branch_timeout: Timeout per analysis branch (default 60s)
        aggregation_timeout: Timeout for aggregation (default 60s)

    Returns:
        List of analysis result dicts
    """
    analyzer = EmailAnalyzer(model_path=model_path)
    try:
        db = SessionLocal()
        try:
            if not email_ids:
                emails = db.query(Email).filter(
                    Email.status.in_(["NEW", "ANALYZING"])
                ).order_by(Email.received_at.desc()).limit(max_emails).all()
            else:
                emails = db.query(Email).filter(Email.id.in_(email_ids)).all()

            if not emails:
                logger.info("No emails to analyze")
                return []

            logger.info(f"Found {len(emails)} email(s) to analyze")

            # Extract email IDs for analysis
            email_ids_to_analyze = [email.id for email in emails]

        finally:
            # Close the listing session BEFORE starting analyses
            # This satisfies requirement A: session closed before workers run
            db.close()

        # Create tasks for all emails with proper timeout propagation
        # Each analyze_single_email_async creates its own session
        tasks = [
            analyzer.analyze_single_email_async(
                email_id,
                branch_timeout=branch_timeout,
                aggregation_timeout=aggregation_timeout
            )
            for email_id in email_ids_to_analyze
        ]

        # Run all analyses concurrently
        results = await asyncio.gather(*tasks)

        # Print formatted summaries
        for result in results:
            formatted = format_result(result, concise=True)
            print(formatted)

        return results

    finally:
        analyzer.close()


def analyze_last_unread_email_sync(
    model_path: str = None,
    branch_timeout: float = 360.0,
    aggregation_timeout: float = 360.0
) -> Optional[Dict[str, Any]]:
    """
    Synchronous convenience function to analyze the last unread email only.
    Returns the analysis result dict or None if no unread email.
    """
    email_id = _get_last_unread_email_id()
    if email_id is None:
        logger.info("No unread emails to analyze")
        return None

    return run_sync(lambda: analyze_single_email_async(
        email_id=email_id,
        model_path=model_path,
        branch_timeout=branch_timeout,
        aggregation_timeout=aggregation_timeout
    ))


def analyze_emails_sync(
    email_ids: List[int] = None,
    model_path: str = None,
    max_emails: int = 5,
    branch_timeout: float = 360.0,
    aggregation_timeout: float = 360.0
) -> List[Dict[str, Any]]:
    """
    Synchronous convenience function for bulk email analysis (deprecated: use analyze_last_unread_email_sync).

    Args:
        email_ids: List of email IDs to analyze
        model_path: Path to LLM model (optional)
        max_emails: Maximum emails to analyze
        branch_timeout: Timeout per analysis branch (default 60s)
        aggregation_timeout: Timeout for aggregation (default 60s)

    Returns:
        List of analysis result dicts
    """
    logger.warning("analyze_emails_sync is deprecated. Use analyze_last_unread_email_sync for single email analysis.")
    return run_sync(lambda: analyze_emails_async(
        email_ids, model_path, max_emails,
        branch_timeout=branch_timeout,
        aggregation_timeout=aggregation_timeout
    ))


def _get_last_unread_email_id() -> Optional[int]:
    """Helper to get the ID of the last unread email."""
    db = SessionLocal()
    try:
        email = db.query(Email).filter(
            Email.status.in_(["NEW", "ANALYZING"])
        ).order_by(Email.received_at.desc()).first()
        return email.id if email else None
    finally:
        db.close()
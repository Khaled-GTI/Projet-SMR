"""
Analysis package - Specialized modules for email security analysis
"""
from .attachment_analyzer import AttachmentAnalyzer, analyze_attachments, analyze_attachments_parallel
from .url_analyzer import URLAnalyzer, analyze_urls, analyze_urls_parallel
from .content_analyzer import ContentAnalyzer, analyze_content, analyze_content_parallel
from .llm_aggregator import LLMAggregator, aggregate_analyses
from .contracts import BranchStatus, BranchResult, validate_llm_json

__all__ = [
    'AttachmentAnalyzer',
    'analyze_attachments',
    'analyze_attachments_parallel',
    'URLAnalyzer',
    'analyze_urls',
    'analyze_urls_parallel',
    'ContentAnalyzer',
    'analyze_content',
    'analyze_content_parallel',
    'LLMAggregator',
    'aggregate_analyses',
    'BranchStatus',
    'BranchResult',
    'validate_llm_json',
]
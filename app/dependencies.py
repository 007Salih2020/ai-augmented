"""Dependency providers."""

from __future__ import annotations

from fastapi import Depends
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import get_db_session
from app.services.browser_analysis import BrowserAnalyzer, get_browser_analyzer
from app.services.finding_triage_service import FindingTriageService
from app.services.graph_client import GraphClient
from app.services.openai_client import AzureOpenAIClient
from app.services.phishing_triage_service import PhishingTriageService


def get_settings_dependency() -> Settings:
    return get_settings()


def get_openai_client(
    settings: Settings = Depends(get_settings_dependency),
) -> AzureOpenAIClient:
    return AzureOpenAIClient(settings=settings)


def get_graph_client(
    settings: Settings = Depends(get_settings_dependency),
) -> GraphClient:
    return GraphClient(settings=settings)


def get_browser_analyzer_dependency(
    settings: Settings = Depends(get_settings_dependency),
) -> BrowserAnalyzer:
    return get_browser_analyzer(settings=settings)


def get_phishing_triage_service(
    db: Session = Depends(get_db_session),
    settings: Settings = Depends(get_settings_dependency),
    openai_client: AzureOpenAIClient = Depends(get_openai_client),
    graph_client: GraphClient = Depends(get_graph_client),
    browser_analyzer: BrowserAnalyzer = Depends(get_browser_analyzer_dependency),
) -> PhishingTriageService:
    return PhishingTriageService(
        db=db,
        settings=settings,
        openai_client=openai_client,
        graph_client=graph_client,
        browser_analyzer=browser_analyzer,
    )


def get_finding_triage_service(
    db: Session = Depends(get_db_session),
    settings: Settings = Depends(get_settings_dependency),
    openai_client: AzureOpenAIClient = Depends(get_openai_client),
) -> FindingTriageService:
    return FindingTriageService(db=db, settings=settings, openai_client=openai_client)

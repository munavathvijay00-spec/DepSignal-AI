from typing import Literal
from uuid import UUID
from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ProjectInput(Input):
    name: str = Field(min_length=1, max_length=100)


class Project(ProjectInput):
    id: UUID


class Question(Input):
    question: str = Field(min_length=1, max_length=500)
    use_groq: bool = Field(False, strict=True)


class SyncInput(Input):
    ecosystem: Literal["PyPI", "npm"]
    source: Literal["github", "osv"]


class Citation(BaseModel):
    id: str
    url: str


class Evidence(BaseModel):
    citation: Citation
    summary: str
    excerpt: str
    affected: list[dict]
    rrf: float | None = None


class Answer(BaseModel):
    mode: Literal["abstain", "evidence_only", "groq"]
    answer: str
    evidence: list[Evidence]


class Scan(BaseModel):
    id: UUID
    created: datetime
    revision: int


class Finding(BaseModel):
    package: str | None
    installed_version: str | None
    ecosystem: str
    status: Literal["affected", "unknown", "no known match"]
    reason: str | None = None
    constraint: str | None = None
    advisories: list[dict]


class Report(Scan):
    findings: list[Finding]
    index_ready: bool


class ImportResult(BaseModel):
    dependencies: int
    unresolved: int


class IndexResult(BaseModel):
    embedded: int
    removed: int
    total: int


class SyncResult(BaseModel):
    feed: str
    seen: int
    changed: int
    checkpoint: datetime
    index: IndexResult | None


class Health(BaseModel):
    last_success: datetime | None
    error: str | None
    stale: bool


class Advisory(BaseModel):
    source: str
    id: str
    canonical: str
    modified: datetime
    summary: str | None

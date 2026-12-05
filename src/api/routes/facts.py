from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from src.db.session import get_db
from src.facts.service import (
    FactConflictError,
    FactConsistencyError,
    FactNotFound,
    ingest_fact,
)
from src.facts.credentials import (
    CredentialConfigurationError,
    ProducerAuthenticationError,
    ProducerAuthorizationError,
)
from src.schemas.facts import FactIngestionResult, StructuredFactIn

router = APIRouter(prefix="/facts", tags=["facts"])


@router.post("", response_model=FactIngestionResult, status_code=202)
def submit_fact(
    payload: StructuredFactIn,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    try:
        return ingest_fact(db, payload, authorization)
    except ProducerAuthenticationError as exc:
        raise HTTPException(
            status_code=401,
            detail="Invalid producer credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except ProducerAuthorizationError as exc:
        raise HTTPException(
            status_code=403,
            detail="Producer is not authorized for the requested tenant and agent",
        ) from exc
    except CredentialConfigurationError as exc:
        raise HTTPException(status_code=503, detail="Producer authentication is unavailable") from exc
    except FactNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except FactConsistencyError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except FactConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

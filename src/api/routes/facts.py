from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from redis.exceptions import RedisError
from sqlalchemy.orm import Session

from src.api.rate_limit import RateLimitExceeded, RateLimitUnavailable, consume_limit
from src.core.config import settings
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


def _consume_fact_rate_limit(redis_client, *, namespace: str, identity: str, limit: int) -> None:
    try:
        consume_limit(redis_client, namespace=namespace, identity=identity, limit=limit)
    except (RateLimitExceeded, RateLimitUnavailable):
        raise
    except (RedisError, OSError, TimeoutError, AttributeError) as exc:
        raise RateLimitUnavailable from exc


@router.post("", response_model=FactIngestionResult, status_code=202)
def submit_fact(
    payload: StructuredFactIn,
    request: Request,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    try:
        redis_client = getattr(request.app.state, "redis_client", None)
        if redis_client is None:
            raise RateLimitUnavailable
        # Use the direct socket peer; forwarded headers are not trusted until a
        # trusted-proxy configuration exists.
        peer = request.client.host if request.client is not None else "unknown"
        _consume_fact_rate_limit(
            redis_client,
            namespace="fact-ip-minute",
            identity=peer,
            limit=settings.fact_ingest_ip_requests_per_minute,
        )

        def limit_authenticated_credential(principal) -> None:
            _consume_fact_rate_limit(
                redis_client,
                namespace="fact-credential-minute",
                identity=principal.credential_id,
                limit=settings.fact_ingest_credential_requests_per_minute,
            )

        return ingest_fact(
            db,
            payload,
            authorization,
            after_authorization=limit_authenticated_credential,
        )
    except RateLimitExceeded as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Fact ingestion rate limit exceeded",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except RateLimitUnavailable as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Fact ingestion is temporarily unavailable",
        ) from exc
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

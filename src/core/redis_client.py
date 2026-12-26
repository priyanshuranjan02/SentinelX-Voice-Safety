from redis import Redis

from src.core.config import settings


def create_redis_client(*, decode_responses: bool = True) -> Redis:
    url = settings.redis_connection_url()
    tls = {"ssl_cert_reqs": "required", "ssl_check_hostname": True} if url.startswith("rediss://") else {}
    return Redis.from_url(
        url,
        **tls,
        decode_responses=decode_responses,
        socket_connect_timeout=settings.redis_socket_timeout,
        socket_timeout=settings.redis_socket_timeout,
    )

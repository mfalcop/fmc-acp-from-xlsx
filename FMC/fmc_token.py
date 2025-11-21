import requests
from typing import Optional, Dict
from loguru import logger


try:
    import urllib3  # type: ignore
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass


def get_token(hostname: str, username: str, password: str, verify: bool = True, timeout: int = 10) -> Dict[str, Optional[str]]:
    """Retrieve an authentication token from a Cisco FMC appliance.

    Returns dict with 'access_token' and 'refresh_token' (may be None).
    Raises RuntimeError on failure or missing access token.
    """
    url = f"https://{hostname}/api/fmc_platform/v1/auth/generatetoken"
    headers = {"Content-Type": "application/json"}
    try:
        resp = requests.post(url, auth=(username, password), headers=headers, verify=verify, timeout=timeout)
        resp.raise_for_status()
    except requests.RequestException as e:
        raise RuntimeError(f"Token request failed: {e}") from e

    access = resp.headers.get("X-auth-access-token")
    refresh = resp.headers.get("X-auth-refresh-token")
    logger.debug(f"Token gotten: {resp}")

    if not access:
        raise RuntimeError(f"No access token header returned. Headers: {dict(resp.headers)}")
    return {"access_token": access, "refresh_token": refresh}


import requests
from typing import Optional, Dict, List

try:
    import urllib3  # type: ignore
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass


def get_domain_id(hostname: str, token: Dict, verify: bool = True, timeout: int = 10) -> Dict[str, Optional[str]]:
    """Retrieve a UUID for the domain in Cisco FMC appliance.

    Returns string with UUID.
    """
    url = f"https://{hostname}/api/fmc_platform/v1/info/domain"
    headers = {"Content-Type": "application/json", "X-auth-access-token": token['access_token']}
    try:
        resp = requests.get(url,  headers=headers, verify=verify, timeout=timeout)
        resp.raise_for_status()
    except requests.RequestException as e:
        raise RuntimeError(f"Token request failed: {e}") from e

    return resp.json()['items']



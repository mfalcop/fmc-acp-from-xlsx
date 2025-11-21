import os
import requests
from typing import List, Dict
# Allow overriding SSL verification via env var FMC_VERIFY_SSL (true/false)
VERIFY_SSL = os.environ.get("FMC_VERIFY_SSL", "false").lower() in ("1", "true", "yes")


def create_access_control_rule(hostname: str, token: Dict, containerUUID: str, data: Dict | List, bulk: bool) -> str:
    url = f"https://{hostname}/api/fmc_config/v1/domain/e276abec-e0f2-11e3-8169-6d9ed49b625f/policy/accesspolicies/{containerUUID}/accessrules?bulk={bulk}"
    headers = {
        "Content-Type": "application/json",
        "X-auth-access-token": token['access_token']
    }
    response = requests.post(url, headers=headers, json=data, verify=VERIFY_SSL)
    # print(f"Status: {response.status_code}")
    # print(response.text)
    return response.json()


def get_access_policies(hostname: str, domainUUID: str, token: Dict) -> List:
    url = f"https://{hostname}/api/fmc_config/v1/domain/{domainUUID}/policy/accesspolicies"
    headers = {
        "Content-Type": "application/json",
        "X-auth-access-token": token['access_token']
    }
    response = requests.get(url, headers=headers, verify=VERIFY_SSL)
    return response.json()



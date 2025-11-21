from FMC.fmc_token import get_token
from FMC.fmc_acp import create_access_control_rule, get_access_policies
from FMC.fmc_system import get_domain_id
from loguru import logger
from typing import Dict, List
import os
import sys
# Allow overriding SSL verification via env var FMC_VERIFY_SSL (true/false)
VERIFY_SSL = os.environ.get("FMC_VERIFY_SSL", "false").lower() in ("1", "true", "yes")


def create_access_rule(data: Dict | List[Dict]) -> Dict:
    """Create an access control rule in FMC"""

    logger.info("Starting script")
    logger.info("Getting token")
    token = get_token(hostname='10.88.243.40:4401', username='api', password='Disco-123', verify=VERIFY_SSL)
    logger.info("Token gotten :)")
    # * Get the domain UUID
    logger.info("Getting the domain UUID")
    domain_name =  "Global"
    domains = get_domain_id(hostname='10.88.243.40:4401', token=token, verify=VERIFY_SSL)
    domain_uuid = next((domain['uuid'] for domain in domains if domain['name'] == domain_name), None)
    logger.info(f"Domain UUID gotten: {domain_uuid}")

    # * Get all the ACPs, retrieve the containerUUID based on the name of the ACP
    logger.info("Getting the policy UUID")
    policy_name = "Test"
    policies = get_access_policies(hostname='10.88.243.40:4401', token=token, domainUUID=domain_uuid)
    # print(policies)
    policy_uuid =  next((policy['id'] for policy in policies['items'] if policy['name'] == policy_name), None)
    logger.info(f"Policy UUID gotten: {policy_uuid}")

    # * Create the Access Control Rules
    #data={
    #     "sourceNetworks": {
    #         "literals": [
    #             {
    #                 "type": "Host",
    #                 "value": "198.18.10.100"
    #             },
    #             {
    #                 "type": "Network",
    #                 "value": "198.18.100.0/24"
    #             }
    #         ]
    #     },
    #     "destinationNetworks": {
    #         "literals": [
    #             {
    #                 "type": "Range",
    #                 "value": "198.19.10.10-198.19.200.10"
    #             },
    #             {
    #                 "type": "Network",
    #                 "value": "198.19.200.0/24"
    #             }
    #         ]
    #     },
    #     "action": "ALLOW",
    #     "enabled": True,
    #     "type": "AccessRule",
    #     "name": "Rule1",
    #     "sendEventsToFMC": True,
    #     "logFiles": False,
    #     "logBegin": True,
    #     "logEnd": False,
    #     "newComments": [
    #         "Rule created via Postman"
    #     ]
    #  }

    data2 = [
    {
        "sourceNetworks": {
            "literals": [
                {
                    "type": "Host",
                    "value": "198.18.10.100"
                },
                {
                    "type": "Network",
                    "value": "198.18.100.0/24"
                }
            ]
        },
        "destinationNetworks": {
            "literals": [
                {
                    "type": "Range",
                    "value": "198.19.10.10-198.19.200.10"
                },
                {
                    "type": "Network",
                    "value": "198.19.200.0/24"
                }
            ]
        },
        "action": "ALLOW",
        "enabled": True,
        "type": "AccessRule",
        "name": "Rule1",
        "sendEventsToFMC": True,
        "logFiles": False,
        "logBegin": True,
        "logEnd": False,
        "newComments": [
            "Rule created via Postman"
        ]
    },
    {
        "sourceNetworks": {
            "literals": [
                {
                    "type": "Host",
                    "value": "198.18.10.100"
                },
                {
                    "type": "Network",
                    "value": "198.18.100.0/24"
                }
            ]
        },
        "destinationNetworks": {
            "literals": [
                {
                    "type": "Range",
                    "value": "198.19.10.10-198.19.200.10"
                },
                {
                    "type": "Network",
                    "value": "198.19.200.0/24"
                }
            ]
        },
        "action": "ALLOW",
        "enabled": True,
        "type": "AccessRule",
        "name": "Rule2",
        "sendEventsToFMC": True,
        "logFiles": False,
        "logBegin": True,
        "logEnd": False,
        "newComments": [
            "Rule created via Postman"
        ]
    }
    ]
    logger.info("Creating access control rules")
    result = create_access_control_rule(hostname='10.88.243.40:4401', token=token, containerUUID=policy_uuid, data=data, bulk=True)
    logger.info(result)
    logger.info(f"Access control rule created successfully")



    # * Create the Access Control Rules
data={
        "sourceNetworks": {
            "literals": [
                {
                    "type": "Host",
                    "name": "VMEDZWPCC300",
                },
                {
                    "type": "Network",
                    "value": "198.18.100.0/24"
                }
            ]
        },
        "destinationNetworks": {
            "literals": [
                {
                    "type": "Range",
                    "value": "198.19.10.10-198.19.200.10"
                },
                {
                    "type": "Network",
                    "value": "198.19.200.0/24"
                }
            ]
        },
        "action": "ALLOW",
        "enabled": True,
        "type": "AccessRule",
        "name": "Rule2",
        "sendEventsToFMC": True,
        "logFiles": False,
        "logBegin": True,
        "logEnd": False,
        "newComments": [
            "Rule created via Postman"
        ]
     }
# create_access_rule(data=data)

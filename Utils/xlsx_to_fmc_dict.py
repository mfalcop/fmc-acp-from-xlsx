from loguru import logger
from tqdm import tqdm


def _parse_and_validate_entry(entry):
    """Parse and validate a colon-separated entry."""
    if not entry or ':' not in entry:
        return None, None
    parts = entry.split(':', 1)
    if len(parts) != 2:
        return None, None
    return parts[0].strip(), parts[1].strip()

def prepare_acp_rules(rules_xlsx, **fmc_objects):
    """Convert Excel rules to FMC AccessRule format."""
    logger.info("Preparing ACP rules from xlsx...")
    obj_host = fmc_objects.get('obj_host', {})
    obj_networks = fmc_objects.get('obj_networks', {})
    obj_grp_networks = fmc_objects.get('obj_grp_networks', {})
    obj_range = fmc_objects.get('obj_range', {})
    obj_fqdn = fmc_objects.get('obj_fqdn', {})
    obj_port = fmc_objects.get('obj_port', {})
    obj_grp_port = fmc_objects.get('obj_grp_port', {})
    obj_prot_port = fmc_objects.get('obj_prot_port', {})
    sec_zones = fmc_objects.get('sec_zones', [])

    rule_dicts = []

    for idx, rule in enumerate(tqdm(rules_xlsx, desc="Preparing rules"), start=1):
        rule_dict = {
            "name": rule.get("Rule Name", f"Rule_{idx}").replace('\n', '-'),
            "action": rule.get("Action", "ALLOW").upper(),
            "enabled": True,
            "section": rule.get("Section", "Mandatory"),
            "type": "AccessRule",
            "sendEventsToFMC": rule.get("Send Events to FMC", True), # Need to check this from the other script
            "logFiles": False, # Need to check this from the other script
            "logBegin": rule.get("Log Begin", False),
            "logEnd": rule.get("Log End", False),
        }

        # Build a mapping from zone name to id for quick lookup
        logger.debug(sec_zones)
        sec_zone_id_map = {z["name"]: z["id"] for z in sec_zones}

        # Source Zones
        if rule.get("Src Zone"):
            rule_dict["sourceZones"] = {
                "objects": [
                    {
                        "name": zone.strip(),
                        "type": "SecurityZone",
                        "id": sec_zone_id_map.get(zone.strip(), "")
                    }
                    for zone in str(rule["Src Zone"]).split('\n') if zone.strip()
                ]
            }


        # Destination Zones
        if rule.get("Dst Zone"):
            rule_dict["destinationZones"] = {
                "objects": [
                    {
                        "name": zone.strip(),
                        "type": "SecurityZone",
                        "id": sec_zone_id_map.get(zone.strip(), "")
                    }
                    for zone in str(rule["Dst Zone"]).split('\n') if zone.strip()
                ]
            }


        # Build a mapping from zone name to id for quick lookup
        # I need to buidl a mapping for all the type of objects -> maybe ne not needed for this project

        logger.debug(obj_host) # This is already mapped

        logger.debug(obj_networks)
        # obj_net_id_map = {z["name"]: z["id"] for z in obj_networks}

        # Source Networks
        # TODO: For this and dest network, it is mapped to a single case with is object host (maybe network, need to test)
        if rule.get("Src Network"):
            rule_dict["sourceNetworks"] = {"objects": []}
            for entry in str(rule["Src Network"]).split('\n'):
                logger.debug(entry)
                name, value = _parse_and_validate_entry(entry)
                logger.debug(name)
                logger.debug(value)
                if name:
                    obj_type = "Host" if '/' not in value else "Network"
                    # Look up id from fmc_objects
                    obj_id = ""
                    if obj_type == "Host":
                        # obj_host is a dict of name: value, but we need id, so we need to change collect_objects to return id as well
                        for host in obj_host:
                            if host == name:
                                obj_id = obj_host[host]
                                break
                    else:
                        for net in obj_networks:
                            if net == name and hasattr(obj_networks, 'id'):
                                obj_id = obj_networks[net]['id']
                                break
                    rule_dict["sourceNetworks"]["objects"].append({
                        "name": name,
                        "type": obj_type,
                        "id": obj_host[name]["id"]
                    })

        # Destination Networks
        if rule.get("Dst Network"):
            rule_dict["destinationNetworks"] = {"objects": []}
            for entry in str(rule["Dst Network"]).split('\n'):
                name, value = _parse_and_validate_entry(entry)
                if name:
                    obj_type = "Host" if '/' not in value else "Network"
                    obj_id = ""
                    if obj_type == "Host":
                        for host in obj_host:
                            if host == name :
                                obj_id = obj_host[host]
                                break
                    else:
                        for net in obj_networks:
                            if net == name and hasattr(obj_networks, 'id'):
                                obj_id = obj_networks[net]['id']
                                break
                    rule_dict["destinationNetworks"]["objects"].append({
                        "name": name,
                        "type": obj_type,
                        "id": obj_host[name]["id"]
                    })

        # Source Ports
        if rule.get("Src Ports"):
            rule_dict["sourcePorts"] = {"objects": []}
            for entry in str(rule["Src Ports"]).split('\n'):
                name, value = _parse_and_validate_entry(entry)
                if name:
                    obj_type = "PortObjectGroup" if value.startswith('{') else "ProtocolPortObject"
                    rule_dict["sourcePorts"]["objects"].append({
                        "name": name,
                        "type": obj_type
                    })

        # Destination Ports
        if rule.get("Dst Ports"):
            rule_dict["destinationPorts"] = {"objects": []}
            for entry in str(rule["Dst Ports"]).split('\n'):
                name, value = _parse_and_validate_entry(entry)
                if name:
                    obj_type = "PortObjectGroup" if value.startswith('{') else "ProtocolPortObject"
                    rule_dict["destinationPorts"]["objects"].append({
                        "name": name,
                        "type": obj_type
                    })

        # Comments
        if rule.get("Comments"):
            rule_dict["newComments"] = [str(rule["Comments"]).strip()]

        rule_dicts.append(rule_dict)

    logger.info(f"Prepared {len(rule_dicts)} rules for creation")
    return rule_dicts

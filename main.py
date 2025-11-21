__version__ = "1.0"
__appname__ = "fmc-acp-create-from-xlsx"
__author__ = "Melanis Falco"
__description__ = "Script to configure ACP rules into FMC from a xlsx file. The xlsx file should have the following columns: 'name', 'action', 'sourceZones', 'destinationZones', 'sourceNetworks', 'destinationNetworks', 'applications', 'services', 'logBegin', 'logEnd'."

import requests
from fireREST import FMC
from Utils.read_excel_file import read_xlsx_file
import json
import pandas as pd
import argparse
import time
from loguru import logger
import os
import sys
from tqdm import tqdm
from Utils.xlsx_to_fmc_dict import prepare_acp_rules
from acp import create_access_rule

# Allow overriding SSL verification via env var FMC_VERIFY_SSL (true/false)
VERIFY_SSL = os.environ.get("FMC_VERIFY_SSL", "false").lower() in ("1", "true", "yes")
logger.remove()
logger.add(
    sys.stdout,
    format=(
        "<blue>{time:YYYY-MM-DD HH:mm:ss.SSS}</blue> | "
        "<level>{level: <8}</level> | "
        "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - "
        "<magenta>{message}</magenta>"
    ),
    colorize=True,
    level="DEBUG",
)

# Override level colors
logger.level("DEBUG", color="<cyan>")
logger.level("INFO",  color="<green>")
logger.level("WARNING", color="<bold><yellow>")
logger.level("ERROR", color="<red>")
logger.level("CRITICAL", color="<red><bold><bg #550000>")

DEFAULTS = {
    "ip_address": os.environ.get("FMC_IP", "10.88.243.40:4401"),
    "username": os.environ.get("FMC_USER", "api"),
    "password": os.environ.get("FMC_PASS", "Disco-123"),
    "domain": os.environ.get("FMC_DOMAIN", "Global"),
    "acp": os.environ.get("FMC_ACP", "Test"),
}

def call_with_retries(func, description=None, retries=3, backoff=1.0):
    """Call `func()` with retries and exponential backoff on exception.

    func: a zero-argument callable that performs the API call and returns the result.
    description: short text used in logs.
    retries: number of attempts.
    backoff: base sleep interval in seconds, multiplied by attempt number.
    """
    last_exc = None
    for attempt in range(1, retries + 1):
        try:
            return func()
        except Exception as e:
            last_exc = e
            logger.warning("Attempt %d/%d failed to %s: %s", attempt, retries, description or getattr(func, '__name__', str(func)), e)
            if attempt == retries:
                logger.error("All %d attempts failed for: %s", retries, description or getattr(func, '__name__', str(func)))
                raise
            sleep_time = backoff * attempt
            logger.info("Sleeping %.1fs before retrying...", sleep_time)
            time.sleep(sleep_time)
    # Shouldn't reach here
    raise last_exc

def collect_objects(fmc):
    """Collect and return the various object maps used by the exporter.

    Returns a tuple: (_obj_host, _obj_networks, _obj_grp_networks, _obj_range,
                       _obj_fqdn, _obj_port, _obj_grp_port, obj_prot_port)
    """
    logger.info("Collecting objects inside collect_objects()...")

    logger.info("Getting Object Host")
    obj_host = call_with_retries(lambda: fmc.object.host.get(), description="get object host")
    _obj_host = {}
    for host in obj_host:
        _obj_host[host["name"]] = {"value": host.get("value"), "id": host.get("id")}

    logger.info("Getting Object Networks")
    obj_networks = call_with_retries(lambda: fmc.object.network.get(), description="get object networks")
    _obj_networks = {net["name"]: net.get("value") for net in obj_networks}

    logger.info("Getting Group Networks")
    obj_grp_networks = call_with_retries(lambda: fmc.object.networkgroup.get(), description="get object network groups")
    _obj_grp_networks = {group['name']: {} for group in obj_grp_networks}
    for group in obj_grp_networks:
        if "literals" in group:
            for inside in group["literals"]:
                _obj_grp_networks[group["name"]][inside["value"]] = inside["value"]
        elif "objects" in group:
            for inside in group["objects"]:
                if "Host" in inside.get("type", ""):
                    _obj_grp_networks[group['name']][inside['name']] = _obj_host.get(inside['name'])
                elif "NetworkGroup" in inside.get("type", ""):
                    _obj_grp_networks[group['name']][inside["name"]] = {"values": _obj_grp_networks.get(inside["name"], {})}
                elif "Network" in inside.get("type", ""):
                    _obj_grp_networks[group['name']][inside["name"]] = _obj_networks.get(inside["name"])

    logger.info("Getting ranges")
    obj_range = call_with_retries(lambda: fmc.object.range.get(), description="get object ranges")
    _obj_range = {ran["name"]: ran.get("value") for ran in obj_range}

    logger.info("Getting fqdn")
    obj_fqdn = call_with_retries(lambda: fmc.object.fqdn.get(), description="get object fqdn")
    _obj_fqdn = {fqdn["name"]: fqdn.get("value") for fqdn in obj_fqdn}

    logger.info("Getting port")
    obj_port = call_with_retries(lambda: fmc.object.port.get(), description="get object port")
    _obj_port = {}
    for port in obj_port:
        if "ProtocolPortObject" in port.get("type", ""):
            _obj_port[port["name"]] = {'Protocol': port.get("protocol"), 'Port': port.get("port", "")}
        elif "ICMPV4Object" in port.get("type", ""):
            _obj_port[port["name"]] = {'icmpType': port.get("icmpType", 'Any')}

    logger.info("Getting port object group")
    obj_grp_port = call_with_retries(lambda: fmc.object.portobjectgroup.get(), description="get object port groups")
    _obj_grp_port = {grp_port['name']: {} for grp_port in obj_grp_port}
    for grp_port in obj_grp_port:
        for obj in grp_port.get("objects", []):
            if "ProtocolPortObject" in obj.get("type", ""):
                entry = _obj_port.get(obj["name"], {})
                _obj_grp_port[grp_port["name"]][obj["name"]] = {"Protocol": entry.get("Protocol"), "Port": entry.get("Port", "")}
            elif "ICMPV4Object" in obj.get("type", ""):
                entry = _obj_port.get(obj["name"], {})
                _obj_grp_port[grp_port["name"]][obj["name"]] = {"icmpType": entry.get("icmpType"), "Port": entry.get("Port", "")}

    logger.info("Getting protocol port object")
    obj_prot_port = call_with_retries(lambda: fmc.object.protocolportobject.get(), description="get protocol port object")

    logger.info("Getting Security Zones")
    sec_zones = call_with_retries(lambda: fmc.object.securityzone.get(), description="get security zones")

    return (_obj_host, _obj_networks, _obj_grp_networks, _obj_range, _obj_fqdn, _obj_port, _obj_grp_port, obj_prot_port, sec_zones)

def _add_to_report(report, category, obj_type, name, expected=None, found=None):
    """Helper function to add entries to the report."""
    entry = {"type": obj_type, "name": name}
    if category == "matches":
        entry["value"] = expected
    elif category == "mismatches":
        entry.update({"expected": expected, "found": found})
    elif category == "not_found":
        entry["expected"] = expected
    report[category].append(entry)

def _compare_network_object(name, value, obj_host, obj_networks, report):
    """Compare a single network object (host or network) against FMC objects."""
    # If value contains '/', treat as network, else as host
    is_host = '/' not in value
    obj_dict = obj_host if is_host else obj_networks
    obj_type = "host" if is_host else "network"

    if name in obj_dict:
        if obj_dict[name] == value:
            logger.info("Found %s object: %s with value: %s", obj_type, name, value)
            _add_to_report(report, "matches", obj_type, name, expected=value)
        else:
            logger.warning("Value mismatch for %s object: %s. Expected: %s, Found: %s", obj_type, name, value, obj_dict[name])
            _add_to_report(report, "mismatches", obj_type, name, expected=value, found=obj_dict[name])
    else:
        logger.debug(f"Object not found in FMC: {name}")
        _add_to_report(report, "not_found", obj_type, name, expected=value)

def _compare_port_group(name, value, obj_grp_port, report):
    """Compare a port group object against FMC port groups."""
    port_content = json.loads(value.replace("'", '"'))
    if name not in obj_grp_port:
        logger.warning("Port group not found in FMC: %s", name)
        _add_to_report(report, "not_found", "port_group", name, expected=value)
        return

    group_ports = obj_grp_port[name]
    for port_name, port_info in port_content.items():
        if port_name in group_ports:
            fmc_port = group_ports[port_name]
            if fmc_port['Protocol'] == port_info['Protocol'] and fmc_port['Port'] == port_info['Port']:
                logger.info("Found port object: %s with value: %s", name, fmc_port)
                _add_to_report(report, "matches", "port", name, expected=value)
            else:
                logger.warning("Value mismatch for port object: %s. Expected: %s, Found: %s", name, value, fmc_port)
                _add_to_report(report, "mismatches", "port", name, expected=value, found=fmc_port)
        else:
            logger.warning("Port not found in FMC group: %s", port_name)
            _add_to_report(report, "not_found", "port", port_name, expected=port_info)

def _compare_port_object(name, value, obj_port, report):
    """Compare a single port object against FMC port objects."""
    logger.debug(name)
    if name not in obj_port:
        logger.warning("Port not found in FMC: %s", name)
        _add_to_report(report, "not_found", "port", name, expected=value)
        return

    protocol, port = value.split('/')
    fmc_port = obj_port[name]
    if fmc_port['Port'] == port and fmc_port['Protocol'] == protocol:
        logger.info("Found port object: %s with value: %s", name, fmc_port)
        _add_to_report(report, "matches", "port", name, expected=value)
    else:
        logger.warning("Value mismatch for port object: %s. Expected: %s, Found: %s", name, value, fmc_port)
        _add_to_report(report, "mismatches", "port", name, expected=value, found=fmc_port)

def _parse_and_validate_entry(entry):
    """Parse and validate a colon-separated entry."""
    if entry.lower() == "any":
        return "any", "any"
    if not entry or ':' not in entry:
        return None, None
    parts = entry.split(':', 1)
    if len(parts) != 2:
        return None, None
    return parts[0].strip(), parts[1].strip()

def compare_objects(rules_xlsx, fmc_objects):
    """Compare objects from xlsx to FMC objects and generate a report of mismatches."""
    logger.info("Comparing objects from xlsx to FMC objects...")
    obj_host, obj_networks, obj_grp_networks, obj_range, obj_fqdn, obj_port, obj_grp_port, obj_prot_port, sec_zones = fmc_objects

    report = {"matches": [], "mismatches": [], "not_found": []}
    #read each line of the Excel file and compare the objects with the FMC objects

    for rule in tqdm(rules_xlsx, desc="Reading rules"):
        logger.debug(f"Processing rule: {rule['Rule Name'].replace('\n', '-')}")

        # Process source and destination networks
        for field in ['Src Network', 'Dst Network']:
            if not rule.get(field):
                continue
            for entry in rule[field].split('\n'):
                name, value = _parse_and_validate_entry(entry)
                if name and value:
                    _compare_network_object(name, value, obj_host, obj_networks, report)

        # Process source and destination ports
        for field in ['Src Ports', 'Dst Port']: # TODO: Check if the Port(s) is coming from the old script
            if not rule.get(field):
                continue
            for entry in rule[field].split('\n'):
                logger.debug(entry)
                name, value = _parse_and_validate_entry(entry)
                if name and value:
                    if name == "any":
                        continue
                    if value.startswith('{'):
                        _compare_port_group(name, value, obj_grp_port, report)
                    else:
                        _compare_port_object(name, value, obj_port, report)

    return report


def main(management_center):
    """
    Main function to read the xlsx file, connect to FMC, collect objects, compare objects from xlsx to FMC objects and prepare for rule creation.

    Steps:
    1. First we read the xlsx file.
    2. Collect all the objects from the FMC
    3. We need to read all the Security Zones we have in the xlsx file
    4. Check if the zones already exists, if not, create them.
    5. We need to read all the Objects we have in the xlsx file
    6. Check if the objects already exists, if not, create them.
    7. Create the [{},{}] file that will be sent to the acp.py file to be pushed in a bulk operation
    """
    # ! Step 1. Read the xlsx file
    read_xlsx_file_path = "Firewall Rules Ashburn.xlsx"
    logger.info(f"Reading the file {read_xlsx_file_path}")
    rules_xlsx = read_xlsx_file(read_xlsx_file_path)

    # * Create FMC client
    logger.info("Getting access to the FMC")
    try:
        fmc = FMC(hostname=management_center['ip_address'], username=management_center['username'],
                  password=management_center['password'], domain=management_center['domain'])
    except Exception as e:
        logger.exception("Failed to create FMC client: %s", e)
        return

    # ! Step 2. collect objects from FMC
    obj_host, obj_networks, obj_grp_networks, obj_range, obj_fqdn, obj_port, obj_grp_port, obj_prot_port, sec_zones = collect_objects(fmc)
    results = compare_objects(rules_xlsx, (obj_host, obj_networks, obj_grp_networks, obj_range, obj_fqdn, obj_port, obj_grp_port, obj_prot_port, sec_zones))
    logger.info(results)
    logger.info(rules_xlsx[0])
    # Build the mapping for prepare_acp_rules
    fmc_objects_dict = {
        'obj_host': obj_host,
        'obj_networks': obj_networks,
        'obj_grp_networks': obj_grp_networks,
        'obj_range': obj_range,
        'obj_fqdn': obj_fqdn,
        'obj_port': obj_port,
        'obj_grp_port': obj_grp_port,
        'obj_prot_port': obj_prot_port,
        'sec_zones': sec_zones
    }

    #print the report in results
    # print("Matches:")
    # for match in results["matches"]:
    # print(match)
    # print("Mismatches:")
    # for mismatch in results["mismatches"]:
    # print(mismatch)
    # print("Not Found:")
    # for not_found in results["not_found"]:
    # print(not_found)
        #prepare_acp_rules(rules_xlsx, collect_objects(fmc))
    # ! Step 3. Read all the Security Zones from xlsx
    zones = {}
    for rule in rules_xlsx:
        zones[rule['Src Zone']] = ""
        zones[rule['Dst Zone']] = ""
    logger.debug(f"Collected {len(zones)} zones.")
    logger.debug(zones)

    # ! Step 4. Checking if the zones already exist or creating them.
    for zone in zones:
        found = next((z for z in sec_zones if z.get("name") == zone), None)
        if not found:
            logger.info(f"Creating zone {zone}")
            res = fmc.object.securityzone.create(data={"name": zone, "type": "SecurityZone", "interfaceMode": "ROUTED",})
            sec_zones.append(res.json())
            logger.info(f"Created zone {zone} with id {res.json().get("id")}")



    # ! Step 5. Reading all the objects from xlsx
    for obj in results['not_found']:
        obj_type = obj.get('type', '').lower()
        name = obj.get('name')
        value = obj.get('expected')
        created = None
        try:
            if obj_type == 'host':
                created = fmc.object.host.create(data={"name": name, "value": value})
                obj_host[name] = value
            elif obj_type == 'network': # TODO: This could fail, need to validate
                created = fmc.object.network.create(data={"name": name, "value": value})
                obj_networks[name] = value
            elif obj_type == 'port':
                protocol, port = value.split('/') if '/' in value else (None, None)
                if protocol and port:
                    created = fmc.object.port.create(data={"name": name, "protocol": protocol, "port": port})
                    obj_port[name] = {'Protocol': protocol, 'Port': port}
            elif obj_type == 'port_group':
                # value is expected to be a JSON string representing the group
                group_ports = json.loads(value.replace("'", '"'))
                objects = []
                for port_name, port_info in group_ports.items():
                    protocol = port_info.get('Protocol')
                    port = port_info.get('Port')
                    if protocol and port:
                        # Ensure port object exists
                        if port_name not in obj_port:
                            port_obj = fmc.object.port.create(data={"name": port_name, "protocol": protocol, "port": port})
                            obj_port[port_name] = {'Protocol': protocol, 'Port': port}
                        objects.append({"name": port_name, "type": "ProtocolPortObject"})
                created = fmc.object.portobjectgroup.create(data={"name": name, "objects": objects})
                obj_grp_port[name] = {p: {'Protocol': group_ports[p]['Protocol'], 'Port': group_ports[p]['Port']} for p in group_ports}
            # Add more types as needed
            if created is not None:
                logger.info(f"Created {obj_type} object: {name} ({value})")
                logger.info(created.json())
        except Exception as e:
            logger.error(f"Failed to create {obj_type} object {name}: {e}")
    # * We need to create the [{}] file to insert the data
    # Prepare rules for creation
    prepared_rules = prepare_acp_rules(rules_xlsx, **fmc_objects_dict)

    # Log first rule as example
    logger.info("Example prepared rule:")
    logger.info(json.dumps(prepared_rules[0], indent=2))
    # create_access_rule(prepared_rules)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Export FMC ACP to CSV")
    parser.add_argument("--ip", default=DEFAULTS["ip_address"], help="FMC IP address")
    parser.add_argument("--user", default=DEFAULTS["username"], help="FMC username")
    parser.add_argument("--pass", dest="password", default=DEFAULTS["password"], help="FMC password")
    parser.add_argument("--domain", default=DEFAULTS["domain"], help="FMC domain")
    parser.add_argument("--acp", default=DEFAULTS["acp"], help="Access control policy name")
    parser.add_argument("--output", default=None, help="Path to output CSV file (defaults to <acp>.csv)")
    args = parser.parse_args()

    management_center = {
        "ip_address": args.ip,
        "username": args.user,
        "password": args.password,
        "domain": args.domain,
        "acp": args.acp,
        "output": args.output
    }

    main(management_center)
from __future__ import annotations

from datalake import AtomType
from soar_sdk.SiemplifyDataModel import EntityTypes

INTEGRATION_NAME: str = "OrangeCyberdefenseDatalakeCTI"
INTEGRATION_DISPLAY_NAME: str = "Orange Cyberdefense Datalake"
PING_SCRIPT_NAME: str = f"{INTEGRATION_DISPLAY_NAME} - Ping"
ENRICH_ENTITIES_SCRIPT_NAME: str = f"{INTEGRATION_DISPLAY_NAME} - Enrich Entities"
DTL_CONNECTOR_NAME: str = "datalake2googlesecops"
ENRICHMENT_PREFIX: str = "Datalake"
DEFAULT_SUSPICIOUS_THRESHOLD: int = 75
SUPPORTED_ENTITY_TYPES: dict[str, AtomType] = {
    EntityTypes.FILEHASH: AtomType.FILE,
    EntityTypes.DOMAIN: AtomType.DOMAIN,
    EntityTypes.HOSTNAME: AtomType.DOMAIN,
    EntityTypes.ADDRESS: AtomType.IP,
    EntityTypes.URL: AtomType.URL,
}

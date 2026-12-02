from __future__ import annotations

from typing import Any

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import (
    add_prefix_to_dict,
    convert_dict_to_json_result_dict,
    output_handler,
)

from ..core import constants, utils
from ..core.action_init import create_api_client


def _build_additional_properties(item: dict[str, Any]) -> dict[str, Any]:
    """Build the curated set of additional properties written to the entity."""
    threat_details = item.get("threat_details") or {}
    # Entity properties are flat strings, so lists are deduplicated (order kept) and joined
    threat_entities = dict.fromkeys(
        category["threat_entity"]
        for tag in threat_details.get("tags") or []
        for category in tag.get("categories") or []
        if category.get("threat_entity")
    )
    source_ids = dict.fromkeys(
        source["source_id"]
        for key in ("sources", "sighting_sources", "whitelist_sources")
        for source in threat_details.get(key) or []
        if source.get("source_id")
    )
    properties = {
        "hashkey": item.get("hashkey"),
        "first_seen": threat_details.get("first_seen"),
        "last_updated": threat_details.get("last_updated"),
        "threat_url": utils.get_threat_gui_url(threat_details),
        "threat_entities": ",".join(threat_entities),
        "sources": ",".join(source_ids),
        "scores": utils.format_risk_scores(threat_details),
        "scores_max": utils.get_max_risk_score(threat_details),
    }
    # Drop empty properties
    return {key: value for key, value in properties.items() if value not in (None, "")}


def _list_entities(header: str, entities: list) -> str:
    return f"{header}:\n" + "\n".join(e.identifier for e in entities)


def _build_output_message(enriched: list, not_found: list) -> str:
    """List the enriched entities, then the ones with no threat found (partner convention)."""
    parts = []
    if enriched:
        parts.append(
            _list_entities(
                f"Successfully enriched the following entities using {constants.INTEGRATION_DISPLAY_NAME}",
                enriched,
            )
        )
    if not_found:
        parts.append(
            _list_entities(
                f"Action wasn't able to enrich the following entities using {constants.INTEGRATION_DISPLAY_NAME}",
                not_found,
            )
        )
    return "\n".join(parts) or "No entities were enriched."


@output_handler
def main() -> None:
    siemplify = SiemplifyAction()
    siemplify.script_name = constants.ENRICH_ENTITIES_SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    enriched_entities: list = []
    not_found_entities: list = []
    suspicious_entities: list = []
    json_results: dict[str, Any] = {}

    try:
        flag_suspicious = siemplify.extract_action_param(
            param_name="Flag Suspicious Entities",
            default_value=True,
            input_type=bool,
            print_value=True,
        )
        threshold = siemplify.extract_configuration_param(
            constants.INTEGRATION_NAME,
            param_name="Suspicious Score Threshold",
            default_value=constants.DEFAULT_SUSPICIOUS_THRESHOLD,
            input_type=int,
            print_value=True,
        )
        if not 0 <= threshold <= 100:
            raise ValueError(f"Suspicious Score Threshold must be between 0 and 100, got {threshold}.")

        siemplify.LOGGER.info("----------------- Main - Started -----------------")
        dtl_manager = create_api_client(siemplify)

        # Get entities from alert
        siemplify.LOGGER.info(f"Found a total of {len(siemplify.target_entities)} entities as input. Filtering now.")

        # Discard unsupported entities
        entities = [e for e in siemplify.target_entities if e.entity_type in constants.SUPPORTED_ENTITY_TYPES]
        siemplify.LOGGER.info(f"Found a total of {len(entities)} entities to enrich after filtering.")

        # Perform bulk lookup
        results: dict[str, Any] = {}
        if entities:
            siemplify.LOGGER.info("Performing bulk lookup now.")
            res = dtl_manager.bulk_lookup([e.identifier for e in entities])
            # The response is keyed by detected atom type, so merge all types.
            # Match results on search_phrase, the exact value we asked for. atom_value is not reliable
            # for that: for files it is the threat's canonical hash (lower case, e.g. the md5 when
            # asked for a sha256), whichever hash and case was asked.
            for items in res.values():
                if not isinstance(items, list):
                    continue
                for item in items:
                    # atom_value only as a fallback, in case a reply has no search_phrase
                    key = item.get("search_phrase") or item.get("atom_value")
                    if key:
                        results[key] = item

        # Count and enrich entities
        for entity in entities:
            item = results.get(entity.identifier)
            if not item or not item.get("threat_found"):
                not_found_entities.append(entity)
                continue

            threat_details = item.get("threat_details") or {}
            entity.additional_properties.update(
                add_prefix_to_dict(_build_additional_properties(item), constants.ENRICHMENT_PREFIX)
            )
            entity.is_enriched = True

            max_risk_score = utils.get_max_risk_score(threat_details)
            if flag_suspicious and max_risk_score is not None and max_risk_score >= threshold:
                # Never reset to False, to keep verdicts from other integrations
                entity.is_suspicious = True
                suspicious_entities.append(entity)

            json_results[entity.identifier] = item
            enriched_entities.append(entity)

        siemplify.LOGGER.info(
            f"Bulk lookup finished. Not found: {len(not_found_entities)}, "
            f"Found: {len(enriched_entities)} ({len(suspicious_entities)} suspicious)."
        )

        if enriched_entities:
            siemplify.update_entities(enriched_entities)
        siemplify.result.add_result_json(convert_dict_to_json_result_dict(json_results))

        output_message = _build_output_message(enriched_entities, not_found_entities)
        result_value = bool(enriched_entities)
        status = EXECUTION_STATE_COMPLETED
    except Exception as e:
        siemplify.LOGGER.error(f"General error performing action {siemplify.script_name}: {e}")
        siemplify.LOGGER.exception(e)
        output_message = f"Error executing action {siemplify.script_name}. Reason: {e}"
        result_value = False
        status = EXECUTION_STATE_FAILED

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()

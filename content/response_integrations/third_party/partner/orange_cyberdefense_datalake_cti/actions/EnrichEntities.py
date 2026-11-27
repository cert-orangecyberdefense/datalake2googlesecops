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


@output_handler
def main() -> None:
    siemplify = SiemplifyAction()
    siemplify.script_name = constants.ENRICH_ENTITIES_SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    count_enriched: int = 0
    count_not_found: int = 0
    count_suspicious: int = 0
    enriched_entities: list = []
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
            results = {
                item["atom_value"]: item
                for items in res.values()
                if isinstance(items, list)
                for item in items
            }

        # Count and enrich entities
        for entity in entities:
            item = results.get(entity.identifier)
            if not item or not item.get("threat_found"):
                count_not_found += 1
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
                count_suspicious += 1

            json_results[entity.identifier] = item
            enriched_entities.append(entity)
            count_enriched += 1

        siemplify.LOGGER.info(
            f"Bulk lookup finished. Enriched: {count_enriched}, suspicious: {count_suspicious}, "
            f"not found: {count_not_found}."
        )

        if count_enriched > 0:
            siemplify.update_entities(enriched_entities)
        siemplify.result.add_result_json(convert_dict_to_json_result_dict(json_results))

        output_message = (
            "Enrichment summary:\n"
            f"Enriched: {count_enriched}\n"
            f"Suspicious: {count_suspicious}\n"
            f"Not found: {count_not_found}"
        )
        result_value = count_enriched > 0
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

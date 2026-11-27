from __future__ import annotations

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler

from ..core import constants
from ..core.action_init import create_api_client


@output_handler
def main() -> None:
    siemplify = SiemplifyAction()
    siemplify.script_name = constants.PING_SCRIPT_NAME
    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    try:
        dtl_manager = create_api_client(siemplify)
        dtl_manager.ping()
        output_message = f"Successfully connected to the {constants.INTEGRATION_DISPLAY_NAME} server!"
        result_value = True
        status = EXECUTION_STATE_COMPLETED
    except Exception as e:
        siemplify.LOGGER.exception(e)
        output_message = f"Failed to connect to the {constants.INTEGRATION_DISPLAY_NAME} server! Error is {e}"
        result_value = False
        status = EXECUTION_STATE_FAILED

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()

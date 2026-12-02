from __future__ import annotations

import os
from typing import TYPE_CHECKING

from . import constants
from .DatalakeManager import DatalakeManager

if TYPE_CHECKING:
    from TIPCommon.types import ChronicleSOAR


def create_api_client(siemplify: ChronicleSOAR) -> DatalakeManager:
    # Load integration parameters
    dtl_env = siemplify.extract_configuration_param(
        constants.INTEGRATION_NAME,
        param_name="Datalake Environment",
        default_value="PROD",
        print_value=True,
    )
    api_key = siemplify.extract_configuration_param(
        constants.INTEGRATION_NAME,
        param_name="API Key",
        is_mandatory=True,
    )
    verify_ssl = siemplify.extract_configuration_param(
        constants.INTEGRATION_NAME,
        param_name="Verify SSL",
        input_type=bool,
        print_value=True,
    )

    # Set User-Agent for interaction with Datalake API
    integration_version = str(siemplify.get_integration_version(constants.INTEGRATION_NAME)).split(".")[0]
    os.environ["OCD_DTL_USER_AGENT_INTEGRATION"] = f"{constants.DTL_CONNECTOR_NAME}/{integration_version}"

    # Create Datalake client wrapper
    return DatalakeManager(
        env=dtl_env.lower(),
        longterm_token=api_key,
        verify=verify_ssl,
    )

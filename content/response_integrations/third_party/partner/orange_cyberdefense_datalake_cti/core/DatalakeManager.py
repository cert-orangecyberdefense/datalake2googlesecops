from __future__ import annotations

from datalake import Datalake, Output


class DatalakeManager:
    def __init__(self, env: str, longterm_token: str, verify: bool):
        self.client = Datalake(
            env=env,
            longterm_token=longterm_token,
            verify=verify,
        )

    def ping(self) -> bool:
        self.client.MyAccount.me()
        return True

    def bulk_lookup(self, atom_values: list[str]) -> dict:
        try:
            return self.client.Threats.bulk_lookup(
                atom_values=atom_values,
                hashkey_only=False,
                output=Output.JSON,
            )
        except ValueError as e:
            # The SDK raises this when no value could be typed (e.g. only invalid
            # domains/hostnames): nothing to look up, so nothing found.
            if "none of your atoms could be typed" in str(e):
                return {}
            raise

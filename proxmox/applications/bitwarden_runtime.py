"""Ordinary Bitwarden runtime admission; migration receipts are not CD inputs."""

import json
from urllib.parse import urlsplit
import private_io as files
import bitwarden


def _selection(selected):
    files.require(
        set(selected) - {"domain_source"}
        == {
            "schema",
            "public_origin",
            "issuer",
        }
        and selected["schema"] == "homelab-bitwarden-runtime-v2",
        "Use the selected Bitwarden runtime contract",
    )
    files.require(selected.get("domain_source", "origin") == "origin",
                  "Select only the declared Bitwarden origin")


def environment_bytes(raw, selected, settings):
    """Validate supplied bytes; the protected app payload owns role continuity."""
    _selection(selected)
    files.require(isinstance(raw, bytes), "Use selected runtime bytes")
    value = json.loads(raw)
    files.require(
        isinstance(value, dict)
        and value
        and all(
            isinstance(k, str)
            and isinstance(v, str)
            and not any(c in v for c in "\r\n\x00")
            for k, v in value.items()
        ),
        "Keep the existing runtime strings in the private file",
    )
    bitwarden.validate_settings(settings)
    origin = selected["public_origin"]
    hostname = urlsplit(origin).hostname
    files.require(
        value.get("BW_DB_PROVIDER") == "mysql"
        and value.get("BW_DB_SERVER") == settings["database_server"]
        and value.get("BW_DB_DATABASE") == settings["database_name"]
        and value.get("BW_DOMAIN")
        and value.get("PUID") == str(settings["data_uid"])
        and value.get("PGID") == str(settings["data_gid"])
        and all(
            value.get(k)
            for k in (
                "BW_DB_USERNAME",
                "BW_DB_PASSWORD",
                "BW_INSTALLATION_ID",
                "BW_INSTALLATION_KEY",
                "globalSettings__identityServer__certificatePassword",
            )
        ),
        "Retain the commissioned endpoint, account and installation identity without conversion",
    )
    if selected.get("domain_source") == "origin":
        files.require(hostname and origin.lower() == "https://" + hostname,
                      "Use a canonical HTTPS origin for Bitwarden")
        vault_key = "globalSettings__baseServiceUri__vault"
        if value.get(vault_key):
            files.require(value[vault_key] in ("https://" + value["BW_DOMAIN"], origin),
                          "Refuse a conflicting retained Bitwarden vault origin")
            value[vault_key] = origin
        # The caller fingerprints and seals the original bytes. Only the
        # rendered environment takes its public hostname from the exposure.
        value["BW_DOMAIN"] = hostname
    else:
        files.require(value["BW_DOMAIN"] == hostname,
                      "Retain the commissioned Bitwarden hostname")
    return value

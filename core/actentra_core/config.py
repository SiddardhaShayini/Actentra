"""Deployment profiles and fail-closed startup configuration validation for Actentra."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from actentra_core.checkpoints import SecurityProfile


class ConfigValidationError(ValueError):
    """Raised when deployment configuration violates security invariants or downgrades."""


class DeploymentProfile(StrEnum):
    """Supported Actentra deployment profiles ordered by assurance level."""

    LOCAL_DEV = "local_dev"
    LOCAL_GATEWAY = "local_gateway"
    CONTROLLED_PILOT = "controlled_pilot"
    EXTERNAL_PRODUCTION = "external_production"


_PROFILE_RANK: dict[DeploymentProfile, int] = {
    DeploymentProfile.LOCAL_DEV: 0,
    DeploymentProfile.LOCAL_GATEWAY: 1,
    DeploymentProfile.CONTROLLED_PILOT: 2,
    DeploymentProfile.EXTERNAL_PRODUCTION: 3,
}


@dataclass(frozen=True, slots=True)
class EnterpriseConfig:
    """Versioned deployment configuration with safe security defaults."""

    config_version: str = "1"
    deployment_profile: DeploymentProfile = DeploymentProfile.LOCAL_DEV
    security_profile: SecurityProfile = SecurityProfile.LOCAL_DEV
    bind_host: str = "127.0.0.1"
    require_tls: bool = True
    require_mtls: bool = False
    require_auth: bool = True
    allow_unauthenticated_loopback: bool = False
    isolated_broker: bool = True
    min_retention_days: int = 90

    def to_safe_dict(self) -> dict[str, Any]:
        """Return non-secret configuration summary for startup diagnostics and health checks."""
        return {
            "config_version": self.config_version,
            "deployment_profile": self.deployment_profile.value,
            "security_profile": self.security_profile.value,
            "bind_host": self.bind_host,
            "require_tls": self.require_tls,
            "require_mtls": self.require_mtls,
            "require_auth": self.require_auth,
            "allow_unauthenticated_loopback": self.allow_unauthenticated_loopback,
            "isolated_broker": self.isolated_broker,
            "min_retention_days": self.min_retention_days,
        }


def validate_startup_config(
    config: EnterpriseConfig,
    *,
    previous_profile: DeploymentProfile | None = None,
    allow_downgrade: bool = False,
) -> EnterpriseConfig:
    """Validate deployment configuration fail-closed and prevent silent profile downgrades."""
    if config.config_version != "1":
        raise ConfigValidationError(f"Unsupported config_version: {config.config_version!r}")

    if (
        previous_profile is not None
        and not allow_downgrade
        and _PROFILE_RANK[config.deployment_profile] < _PROFILE_RANK[previous_profile]
    ):
        raise ConfigValidationError(
            f"Silent security profile downgrade blocked: "
            f"{previous_profile.value!r} -> {config.deployment_profile.value!r}"
        )

    is_loopback = config.bind_host.strip() in ("127.0.0.1", "::1", "localhost")

    if config.deployment_profile in (
        DeploymentProfile.CONTROLLED_PILOT,
        DeploymentProfile.EXTERNAL_PRODUCTION,
    ):
        if config.security_profile == SecurityProfile.LOCAL_DEV:
            raise ConfigValidationError(
                f"Deployment profile '{config.deployment_profile.value}' cannot use "
                "security_profile='local_dev'"
            )
        if not config.require_auth:
            raise ConfigValidationError(
                f"Deployment profile '{config.deployment_profile.value}' requires require_auth=True"
            )
        if config.allow_unauthenticated_loopback:
            raise ConfigValidationError(
                f"Deployment profile '{config.deployment_profile.value}' prohibits "
                "allow_unauthenticated_loopback=True"
            )
        if not is_loopback and not config.require_tls:
            raise ConfigValidationError(
                f"Deployment profile '{config.deployment_profile.value}' requires require_tls=True "
                "when binding to a non-loopback interface"
            )
        if (
            config.deployment_profile == DeploymentProfile.EXTERNAL_PRODUCTION
            and config.security_profile != SecurityProfile.EXTERNAL_PRODUCTION
        ):
            raise ConfigValidationError(
                "Deployment profile 'external_production' requires "
                "security_profile='external_production'"
            )
        if (
            config.deployment_profile == DeploymentProfile.EXTERNAL_PRODUCTION
            and not config.isolated_broker
        ):
            raise ConfigValidationError(
                "Deployment profile 'external_production' requires isolated_broker=True"
            )

    if config.min_retention_days < 1:
        raise ConfigValidationError("min_retention_days must be >= 1")

    return config

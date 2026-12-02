import os
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, field_validator

Decision = Literal["allow", "deny", "approval"]
Effect = Literal["read", "write"]
SqlAction = Literal["select", "insert", "update", "delete"]
Positive = Annotated[StrictInt, Field(ge=1)]
Nonnegative = Annotated[StrictInt, Field(ge=0)]
Name = Annotated[StrictStr, Field(pattern=r"^[a-z][a-z0-9_-]{0,47}$")]


class UniqueLoader(yaml.SafeLoader):
    """Reject duplicate YAML keys, including repeated policy rules."""


def unique_mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if not isinstance(key, str) or key in result:
            raise ValueError(f"invalid or duplicate YAML key: {key!r}")
        result[key] = loader.construct_object(value_node)
    return result


UniqueLoader.add_constructor("tag:yaml.org,2002:map", unique_mapping)


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Tool(Model):
    cost: Nonnegative = 1
    timeout_seconds: Annotated[StrictInt, Field(ge=1, le=60)] = 5


class Sql(Tool):
    kind: Literal["sql"]
    database: StrictStr
    tables: Annotated[list[StrictStr], Field(min_length=1)]
    rules: dict[SqlAction, Decision]
    max_rows: Annotated[StrictInt, Field(ge=1, le=1000)] = 100


class File(Tool):
    kind: Literal["file"]
    root: StrictStr
    decision: Literal["allow", "deny", "approval"] = "deny"


class Capability(Tool):
    effect: Effect = "write"
    decision: Decision = "deny"


class Command(Capability):
    kind: Literal["command"]
    executable: StrictStr
    arguments: Annotated[list[list[StrictStr]], Field(min_length=1)]

    @field_validator("executable")
    @classmethod
    def absolute_path(cls, value):
        if not Path(value).is_absolute():
            raise ValueError("command executable must use an absolute path")
        if os.name == "nt" and Path(value).suffix.lower() != ".exe":
            raise ValueError("Windows capability must point to an .exe")
        return value


class Http(Capability):
    kind: Literal["http"]
    url: StrictStr
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"

    @field_validator("url")
    @classmethod
    def validate_url(cls, value):
        import httpx

        url = httpx.URL(value)
        if url.scheme != "https" or not url.host or url.userinfo or url.fragment:
            raise ValueError("HTTP target must be a fixed HTTPS URL without credentials")
        return str(url)


class Upstream(Capability):
    kind: Literal["mcp"]
    executable: StrictStr
    args: list[StrictStr] = Field(default_factory=list)
    upstream_tool: StrictStr
    environment: list[StrictStr] = Field(default_factory=list)

    @field_validator("executable")
    @classmethod
    def absolute_path(cls, value):
        return Command.absolute_path(value)


ToolConfig = Annotated[Sql | File | Command | Http | Upstream, Field(discriminator="kind")]


class Limits(Model):
    calls: Positive = 30
    credits: Nonnegative = 50
    max_output_bytes: Annotated[StrictInt, Field(ge=128, le=1_048_576)] = 16_384
    max_input_bytes: Annotated[StrictInt, Field(ge=128, le=262_144)] = 16_384
    approval_ttl_seconds: Annotated[StrictInt, Field(ge=1, le=3600)] = 300


class Policy(Model):
    version: Literal[1]
    limits: Limits = Limits()
    injection: Literal["quarantine", "label"] = "quarantine"
    tools: Annotated[dict[Name, ToolConfig], Field(min_length=1)]

    @classmethod
    def load(cls, path: Path):
        with path.open("rb") as source:
            data = source.read(262_145)
        if len(data) > 262_144:
            raise ValueError("policy exceeds 256 KiB")
        return cls.model_validate(yaml.load(data, Loader=UniqueLoader))

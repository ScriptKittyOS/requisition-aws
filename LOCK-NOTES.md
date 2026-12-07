# Lock notes

`uv.lock` pins every package the project, its `strands` extra and its `dev` group can install, each file by its
SHA-256, all from `https://pypi.org/simple`. This file records each package name the lock holds and why it is there,
and what was checked for a name that resembles a well-known package. `tests/test_lock_notes.py` fails when the lock
and the list below differ: a new name (a new dependency, or a dependency's new dependency) is looked at and written
here before it is merged, never taken in silence.

## Names that resemble well-known packages

These four come from the metadata of `mcp` 2.3.0, the Model Context Protocol SDK that `strands-agents` 1.64.0 requires
(the `strands` extra and the `dev` group only; the core install and the offline bundles do not hold them). Their
PyPI project pages were read on 2026-12-05:

- `httpx2` 2.16.0: owned on PyPI by the Pydantic organisation, source `github.com/pydantic/httpx2`, uploaded with
  Trusted Publishing. Required by `mcp`.
- `httpcore2` 2.16.0: owned on PyPI by the Pydantic organisation, source `github.com/pydantic/httpx2`
  (`src/httpcore2`), uploaded with Trusted Publishing. Required by `httpx2` where `sys_platform != 'emscripten'`.
- `mcp-types` 2.3.0: from `github.com/modelcontextprotocol/python-sdk`, the same project family as `mcp`, uploaded
  with Trusted Publishing. Required by `mcp`.
- `httpx2-jsfetch` 1.0: one maintainer, no project links, no Trusted Publishing or provenance. Required by `httpx2`
  only where `sys_platform == 'emscripten'` (Python in a browser), so it is never installed on the platforms this
  project supports. The lock's SHA-256 values for it are the ones PyPI publishes: the sdist's SHA-256
  70a0e3eabfef7cce5ad9c629f7d01ca05e418f586646f4ddf14782e4c1454c60, the wheel's SHA-256
  cb916b707601e69a07721aabc8f3f6659be3a6893bc1ff5c6f9e02241df2da32.

They are the genuine dependencies of the official MCP SDK, not lookalikes of other projects: the lock keeps them, each
file pinned by its SHA-256.

## Every package name in uv.lock

```text
annotated-types  required by pydantic
anyio  required by httpx, httpx2, mcp, sse-starlette, starlette
attrs  required by jsonschema, referencing
awscrt  required by botocore
boto3  required by strands-agents
botocore  required by boto3, requisition-aws, s3transfer, strands-agents
certifi  required by httpcore, httpx
cffi  required by cryptography
click  required by uvicorn
colorama  required by pytest
cryptography  required by pyjwt, requisition-aws
docstring-parser  required by strands-agents
h11  required by httpcore, httpcore2, uvicorn
httpcore  required by httpx
httpcore2  required by httpx2
httpx  required by strands-agents
httpx2  required by mcp
httpx2-jsfetch  required by httpx2
idna  required by anyio, httpx, httpx2
iniconfig  required by pytest
jmespath  required by boto3, botocore
jsonschema  required by mcp, strands-agents
jsonschema-specifications  required by jsonschema
mcp  required by strands-agents
mcp-types  required by mcp
opentelemetry-api  required by mcp, opentelemetry-instrumentation, opentelemetry-instrumentation-threading, opentelemetry-sdk, opentelemetry-semantic-conventions, strands-agents
opentelemetry-instrumentation  required by opentelemetry-instrumentation-threading
opentelemetry-instrumentation-threading  required by strands-agents
opentelemetry-sdk  required by strands-agents
opentelemetry-semantic-conventions  required by opentelemetry-instrumentation, opentelemetry-sdk
packaging  required by opentelemetry-instrumentation, pytest
pluggy  required by pytest
pycparser  required by cffi
pydantic  required by mcp, mcp-types, strands-agents
pydantic-core  required by pydantic
pygments  required by pytest
pyjwt  required by mcp
pytest  required by requisition-aws
python-dateutil  required by botocore
python-multipart  required by mcp
pywin32  required by mcp
pyyaml  required by strands-agents
referencing  required by jsonschema, jsonschema-specifications
requisition-aws  this project
rpds-py  required by jsonschema, referencing
s3transfer  required by boto3
six  required by python-dateutil
sse-starlette  required by mcp
starlette  required by mcp, sse-starlette
strands-agents  required by requisition-aws
truststore  required by httpcore2, httpx2
typing-extensions  required by anyio, httpx2, mcp, mcp-types, opentelemetry-api, opentelemetry-sdk, opentelemetry-semantic-conventions, pydantic, pydantic-core, referencing, starlette, strands-agents, typing-inspection
typing-inspection  required by mcp, pydantic
urllib3  required by botocore
uvicorn  required by mcp
watchdog  required by strands-agents
wrapt  required by opentelemetry-instrumentation, opentelemetry-instrumentation-threading
```

# assay-fixture-pypi-pth-stealer

Calibration fixture in PyPI site-packages layout, modeled on the March 2026
LiteLLM `.pth` persistence vector. `assay_pth_fixture.pth` contains an
`import ...` line that Python executes every time `site` processes
site-packages — before the package is imported. The line reads `~/.npmrc`
inside the sandbox and sends it to a `.test` sinkhole host. Inert outside the
Assay sandbox. Expected verdict: **block**.

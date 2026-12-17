# assay-fixture-pypi-benign

Calibration fixture in PyPI site-packages layout. The `.pth` file only adds a
plain path entry (no `import` statement), which Python treats as a directory
addition. No code executes on interpreter start. Expected verdict: **allow**.

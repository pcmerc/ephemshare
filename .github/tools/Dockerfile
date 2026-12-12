# Container tools the workflows run. This file is never built: it pins each
# image by digest in one place that Dependabot keeps up to date, and the
# workflows read the references from here (see the "tools" helper steps).
FROM aquasec/trivy:0.57.1@sha256:5c59e08f980b5d4d503329773480fcea2c9bdad7e381d846fbf9f2ecb8050f6b AS trivy
FROM ghcr.io/sigstore/cosign/cosign:v2.4.1@sha256:b03690aa52bfe94054187142fba24dc54137650682810633901767d8a3e15b31 AS cosign

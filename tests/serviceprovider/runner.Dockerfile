# The one image tests/serviceprovider runs everywhere in its cluster: the
# executor controller the chart installs (its Deployment passes only arguments,
# so cloop is the entrypoint) and every runner Pod the controller starts on a
# customer's dedicated nodes.
#
# cloop as the suite builds it (tests/serviceprovider/sphub), git, the
# deterministic stand-in for the claude CLI, and the suite's test CA among the
# system's roots: the hub and the fake Azure the controller talks to serve
# certificates it issued, as a provider's would be issued by a CA its nodes
# trust. serviceprovider_test.go assembles the context; the nodes import the
# image when they start.
ARG BASE=alpine:3.20
FROM ${BASE}
RUN apk add --no-cache git ca-certificates
COPY ca.crt /usr/local/share/ca-certificates/cloop-sp-e2e.crt
RUN update-ca-certificates
# The test copies both in mode 0755, which COPY keeps.
COPY cloop claude /usr/local/bin/
# Runner Pods run as 65532 with a read-only root; the controller mounts what
# they write. The chart's controller Pods run as the same user.
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cloop"]

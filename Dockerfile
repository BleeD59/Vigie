# syntax=docker/dockerfile:1
# Image de Vigie (CLI uniquement) : construction depuis les sources, exécution
# sur une base distroless sans shell, utilisateur non root.
#
#   docker run --rm -v vigie-data:/data ghcr.io/bleed59/vigie update
#   docker run --rm --network none -v vigie-data:/data:ro -v "$PWD:/src:ro" \
#     ghcr.io/bleed59/vigie scan /src --format sarif -o /dev/stdout
#
# Les images de base sont référencées par étiquette ; la publication
# (`release.yml`) affiche leurs empreintes résolues dans le résumé.

ARG RUST_IMAGE=rust:1.97-slim-trixie
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot

FROM ${RUST_IMAGE} AS build
WORKDIR /build
COPY . .
RUN cargo build --release --locked -p vigie-cli \
 && install -D -m 0755 target/release/vigie /out/vigie \
 && install -d -m 0755 /out/data

FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="Vigie" \
      org.opencontainers.image.description="Audit de sécurité de code, sans IA, hors ligne" \
      org.opencontainers.image.source="https://github.com/BleeD59/Vigie" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /out/vigie /usr/local/bin/vigie
COPY --from=build --chown=65532:65532 /out/data /data
COPY LICENSE NOTICE /usr/share/doc/vigie/
ENV VIGIE_HOME=/data
USER 65532:65532
WORKDIR /src
# Outil en ligne de commande lancé pour une analyse puis arrêté, pas un
# service : aucune sonde de santé n'a de sens (forme officielle « NONE »).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/vigie"]
CMD ["--help"]

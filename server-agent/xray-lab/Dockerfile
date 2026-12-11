# Build context must contain ONLY the independently verified Xray ELF
# and this Dockerfile. No downloads or build-time commands.
FROM scratch
COPY --chmod=0555 xray /xray
USER 65532:65532
ENTRYPOINT ["/xray"]
CMD ["run", "-config", "/config.json"]

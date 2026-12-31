FROM kopia/kopia:0.23.1 AS kopia
FROM mcr.microsoft.com/powershell:latest
COPY --from=kopia /bin/kopia /usr/local/bin/kopia
RUN useradd -m client
USER client

# Docker environment pending

The initial import preserves the host laboratory and STM32 project.
It does not yet include a Dockerfile, Compose configuration, or a built/tested
STM32 image.

The MTC reference from the MT laboratory is commit
`e52c8d7a46c3484308205a38f09432cd4d962cf5`, with the declared image chain
`mt-tls-lab:local → mt-tls-mtc:local`. Its Dockerfiles declare OpenSSL 3.4.7,
liboqs 0.16.0, and oqs-provider 0.12.0-rc2. A local tag does not identify a
reproducible image: its actual identity still needs to be pinned and recorded.

The future image will retain the server and versioned scripts, mount laboratory
fixtures read-only, and persist results outside the container. The UART bridge
will remain on the Mac and connect to the TCP port published on loopback.
Support for `--device /dev/cu.usbmodem103` in Docker Desktop is not assumed.

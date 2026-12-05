FROM debian:trixie-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends make gcc libc6-dev libmbedtls-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN make clean && make CC=gcc build/ac build/wtp

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libmbedtls21 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/build/ac /usr/local/bin/ac
COPY --from=build /src/build/wtp /usr/local/bin/wtp

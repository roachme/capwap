FROM debian:bookworm-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends make gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN make clean && make CC=gcc build/ac build/wtp

FROM debian:bookworm-slim
COPY --from=build /src/build/ac /usr/local/bin/ac
COPY --from=build /src/build/wtp /usr/local/bin/wtp

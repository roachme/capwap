FROM debian:trixie-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends make gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN make clean && make CC=gcc build/ac build/wtp build/sta_test

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends procps \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/build/ac /usr/local/bin/ac
COPY --from=build /src/build/wtp /usr/local/bin/wtp
COPY --from=build /src/build/sta_test /usr/local/bin/sta_test
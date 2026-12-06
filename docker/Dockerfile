FROM debian:trixie-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends make gcc libc6-dev libmbedtls-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN make clean && make CC=gcc build/ac build/wtp build/clear_join build/ue_test

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libmbedtls21 procps \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/build/ac /usr/local/bin/ac
COPY --from=build /src/build/wtp /usr/local/bin/wtp
COPY --from=build /src/build/clear_join /usr/local/bin/clear_join
COPY --from=build /src/build/ue_test /usr/local/bin/ue_test

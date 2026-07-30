ARG TEST_IMAGE
FROM ${TEST_IMAGE}

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY pnet /usr/local/bin/pnet
RUN chmod +x /usr/local/bin/pnet

WORKDIR /etc/pnet

ENTRYPOINT ["/usr/local/bin/pnet"]

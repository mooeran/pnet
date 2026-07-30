ARG CLOUDFLARED_IMAGE
ARG RUNTIME_IMAGE

FROM ${CLOUDFLARED_IMAGE} AS cloudflared_bin

FROM ${RUNTIME_IMAGE}

COPY --from=cloudflared_bin /usr/local/bin/cloudflared /usr/local/bin/cloudflared

ADD ./pnet /usr/local/bin/pnet
ADD ./entrypoint.sh /entrypoint.sh
RUN chmod +x /usr/local/bin/pnet /entrypoint.sh

WORKDIR /etc/pnet

ENTRYPOINT ["/entrypoint.sh"]
CMD ["-c", "/etc/pnet/pnet.yml"]

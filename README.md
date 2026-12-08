# Socklet

[![Package Version](https://img.shields.io/hexpm/v/socklet?style=for-the-badge&color=75618E)](https://hex.pm/packages/socklet)
[![Hex Docs](https://img.shields.io/website?url=https%3A%2F%2Fsocklet.hexdocs.pm%2F&style=for-the-badge&label=hex&up_message=docs&up_color=FF891F&down_message=not%20found&down_color=lightgrey)](https://socklet.hexdocs.pm/)
[![Tests](https://img.shields.io/github/actions/workflow/status/whiplash-server/socklet/test.yml?branch=main&style=for-the-badge&label=tests)](https://github.com/whiplash-server/socklet/actions/workflows/test.yml)

TCP and TLS sockets for Pooka clients and servers. Sockets are passive,
so a slow reader holds the sender back. TLS always verifies the server
against the system's certificates or a PEM bundle and checks its name,
plain connections can upgrade to TLS (STARTTLS), and ALPN picks a protocol.

## Installation

```sh
pooka add socklet
```

## Usage

```pooka
module main

import pooka/io
import socklet.{System}

main() {
  match socklet.connect_tls("example.com", 443, 5000, System(), ["http/1.1"]) {
    Ok(socket) -> {
      let request = "HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
      let _ = socklet.send(socket, <<request:utf8>>)
      echo socklet.receive(socket, 5000)
      socklet.close(socket)
    }
    Error(reason) -> io.println("Could not connect: " + reason)
  }
}
```

## Licence

Licensed under the [Apache License, Version 2.0](LICENSE).

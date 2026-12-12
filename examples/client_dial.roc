app [] { pkg: "../src/main.roc" }

import pkg.Ws
import pkg.Client
import pkg.Handshake
import pkg.Base64

## How a client adapter over bytes supplies `dial!`, with no platform. The
## "platform" here has plain streams only, as basic-webserver's `Tcp`: its
## `dial!` opens a scripted stream for `Plain` and gives `Unsupported` for
## `Tls`, before it connects. An adapter with TLS (basic-cli's
## `Tcp.connect_tls!`) opens a TLS stream for `Tls({ trust })` instead, with
## `host` as the server name.
Link : { host : Str, reads : List(List(U8)), written : List(List(U8)) }

transport : Client.Transport(Link, [])
transport = {
	write_bytes!: |link, bytes| Ok({ ..link, written: link.written.append(bytes) }),
	read_up_to!: |link, _| match link.reads {
		[] => Ok((link, End))
		[bytes, .. as rest] => Ok(({ ..link, reads: rest }, Data(bytes)))
	},
	random_bytes!: |link, n| Ok((link, List.repeat(7, n))),
}

## The server's answer to the handshake of `transport` (its key is sixteen 7s).
answer : List(U8)
answer = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${Handshake.accept_key(Base64.encode(List.repeat(7, 16)))}\r\n\r\n".to_utf8()

dial! : Client.Endpoint => Try(Link, Client.Error([]))
dial! = |endpoint| match endpoint.tls {
	Plain => Ok({ host: "${endpoint.host}:${endpoint.port.to_str()}", reads: [answer], written: [] })
	Tls(_) => Err(Unsupported("wss:// needs TLS, which this platform does not have"))
}

## The adapter's `Ws.Connect`.
connect! : Ws.ConnectRequest => Try(Ws.Opened(Client.Conn(Link, [])), Client.Error([]))
connect! = |request| Client.connect!(transport, dial!, request)

main! = |_args| {
	echo!("endpoint of wss://[::1]:8443/feed: ${Str.inspect(Client.endpoint({ url: "wss://[::1]:8443/feed", tls: { trust: DangerAcceptInvalidCerts } }))}\n")
	match connect!({ url: "ws://example.com/chat" }) {
		Ok(opened) => echo!("ws:// dialed ${opened.conn.link().host}, handshake done\n")
		Err(err) => echo!("ws:// failed: ${Str.inspect(err)}\n")
	}
	match connect!({ url: "wss://example.com/chat" }) {
		Ok(_) => echo!("wss:// opened\n")
		Err(err) => echo!("wss://: ${Str.inspect(err)}\n")
	}
	match connect!({ url: "http://example.com/" }) {
		Ok(_) => echo!("http:// opened\n")
		Err(err) => echo!("http://: ${Str.inspect(err)}\n")
	}
	Ok({})
}

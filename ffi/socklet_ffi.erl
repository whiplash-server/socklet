%% SPDX-License-Identifier: Apache-2.0
%% The operating-system boundary for Socklet: gen_tcp and ssl, with every
%% socket tagged by its kind so Pooka sees one opaque type. Sockets are
%% passive: bytes wait in the kernel until a process asks for them.
-module(socklet_ffi).
-export([connect/3, connect_tls/5, upgrade/5, listen/2, listen_tls/5, accept/2,
         send/2, recv/3, close/1, close_listener/1, shutdown_write/1,
         local_port/1, listener_port/1, peer/1, transfer/2, negotiated/1]).

%% `exit_on_close` false keeps a socket open for sending after the other
%% side has finished sending, so half-closed connections work.
-define(OPTIONS, [binary, {packet, raw}, {active, false}, {nodelay, true}, {exit_on_close, false}]).

connect(Host, Port, Timeout) ->
    case address(Host) of
        {ok, Address, Family} ->
            wrap(tcp, gen_tcp:connect(Address, Port, [Family | ?OPTIONS], Timeout));
        Error -> Error
    end.

connect_tls(Host, Port, Timeout, Trust, Protocols) ->
    case tls_client(Host, Trust, Protocols) of
        {ok, Tls} ->
            case address(Host) of
                {ok, Address, Family} ->
                    wrap(tls, ssl:connect(Address, Port, [Family | ?OPTIONS] ++ Tls, Timeout));
                Error -> Error
            end;
        Error -> Error
    end.

%% Start TLS on a connected socket, as PostgreSQL and SMTP do after a
%% plain-text request.
upgrade({tcp, Socket}, Host, Timeout, Trust, Protocols) ->
    case tls_client(Host, Trust, Protocols) of
        {ok, Tls} -> wrap(tls, ssl:connect(Socket, Tls, Timeout));
        Error -> Error
    end;
upgrade({tls, _}, _, _, _, _) -> {error, <<"already secure">>}.

listen(Address, Port) ->
    case bind(Address) of
        {ok, Bind} ->
            case gen_tcp:listen(Port, Bind ++ ?OPTIONS ++ [{reuseaddr, true}, {backlog, 1024}]) of
                {ok, Listener} -> {ok, {tcp, Listener}};
                {error, Reason} -> {error, text(Reason)}
            end;
        Error -> Error
    end.

listen_tls(Address, Port, Certificate, Key, Protocols) ->
    case bind(Address) of
        {ok, Bind} ->
            case application:ensure_all_started(ssl) of
                {ok, _} ->
                    Alpn = case Protocols of [] -> []; _ -> [{alpn_preferred_protocols, Protocols}] end,
                    Options = Bind ++ ?OPTIONS ++ [{reuseaddr, true}, {backlog, 1024},
                        {certfile, binary_to_list(Certificate)}, {keyfile, binary_to_list(Key)},
                        {versions, ['tlsv1.3', 'tlsv1.2']}] ++ Alpn,
                    case ssl:listen(Port, Options) of
                        {ok, Listener} -> {ok, {tls, Listener}};
                        {error, Reason} -> {error, text(Reason)}
                    end;
                {error, _} -> {error, <<"tls unavailable">>}
            end;
        Error -> Error
    end.

%% A failed TLS handshake is one bad client, reported as "handshake".
accept({tls, Listener}, Timeout) ->
    case ssl:transport_accept(Listener, Timeout) of
        {ok, Client} ->
            case ssl:handshake(Client, Timeout) of
                {ok, Secure} -> {ok, {tls, Secure}};
                {error, _} -> ssl:close(Client), {error, <<"handshake">>}
            end;
        {error, Reason} -> {error, text(Reason)}
    end;
accept({tcp, Listener}, Timeout) -> wrap(tcp, gen_tcp:accept(Listener, Timeout)).

send({tls, Socket}, Bytes) -> unit(ssl:send(Socket, Bytes));
send({tcp, Socket}, Bytes) -> unit(gen_tcp:send(Socket, Bytes)).

recv({tls, Socket}, Length, Timeout) -> bytes(ssl:recv(Socket, Length, Timeout));
recv({tcp, Socket}, Length, Timeout) -> bytes(gen_tcp:recv(Socket, Length, Timeout)).

close({tls, Socket}) -> _ = ssl:close(Socket), nil;
close({tcp, Socket}) -> _ = gen_tcp:close(Socket), nil.

close_listener(Listener) -> close(Listener).

shutdown_write({tls, Socket}) -> unit(ssl:shutdown(Socket, write));
shutdown_write({tcp, Socket}) -> unit(gen_tcp:shutdown(Socket, write)).

local_port({tls, Socket}) -> port(ssl:sockname(Socket));
local_port({tcp, Socket}) -> port(inet:sockname(Socket)).

listener_port(Listener) -> local_port(Listener).

peer({tls, Socket}) -> endpoint(ssl:peername(Socket));
peer({tcp, Socket}) -> endpoint(inet:peername(Socket)).

transfer({tls, Socket}, Pid) -> unit(ssl:controlling_process(Socket, Pid));
transfer({tcp, Socket}, Pid) -> unit(gen_tcp:controlling_process(Socket, Pid)).

negotiated({tls, Socket}) ->
    case ssl:negotiated_protocol(Socket) of
        {ok, Protocol} -> {some, Protocol};
        _ -> none
    end;
negotiated({tcp, _}) -> none.

%% --- helpers ------------------------------------------------------------------

%% Verify the server: its chain against the system's trusted certificates or
%% a PEM bundle, and its name against the host, as HTTPS clients do.
tls_client(Host, Trust, Protocols) ->
    case application:ensure_all_started(ssl) of
        {ok, _} ->
            Name = binary_to_list(Host),
            %% `none` trusts the system's certificates; `{some, File}` a PEM bundle.
            Roots = case Trust of
                none -> {ok, [{cacerts, public_key:cacerts_get()}]};
                {some, File} ->
                    case filelib:is_regular(File) of
                        true -> {ok, [{cacertfile, binary_to_list(File)}]};
                        false -> {error, <<"the CA file is missing">>}
                    end
            end,
            case Roots of
                {ok, Trusted} ->
                    Sni = case inet:parse_address(Name) of
                        {ok, _} -> [];
                        _ -> [{server_name_indication, Name}]
                    end,
                    Alpn = case Protocols of [] -> []; _ -> [{alpn_advertised_protocols, Protocols}] end,
                    {ok, [{verify, verify_peer}, {versions, ['tlsv1.3', 'tlsv1.2']},
                          {customize_hostname_check, [{match_fun, public_key:pkix_verify_hostname_match_fun(https)}]}]
                         ++ Trusted ++ Sni ++ Alpn};
                Error -> Error
            end;
        {error, _} -> {error, <<"tls unavailable">>}
    end.

address(Host) ->
    Name = binary_to_list(Host),
    case inet:parse_address(Name) of
        {ok, Ip} when tuple_size(Ip) =:= 8 -> {ok, Ip, inet6};
        {ok, Ip} -> {ok, Ip, inet};
        {error, _} when Name =/= [] -> {ok, Name, inet};
        _ -> {error, <<"invalid address">>}
    end.

bind(Address) ->
    case inet:parse_address(binary_to_list(Address)) of
        {ok, Ip} when tuple_size(Ip) =:= 8 -> {ok, [inet6, {ip, Ip}]};
        {ok, Ip} -> {ok, [inet, {ip, Ip}]};
        {error, _} -> {error, <<"invalid address">>}
    end.

wrap(Kind, {ok, Socket}) -> {ok, {Kind, Socket}};
wrap(_, {error, Reason}) -> {error, text(Reason)}.

unit(ok) -> {ok, nil};
unit({error, Reason}) -> {error, text(Reason)}.

bytes({ok, Bytes}) -> {ok, Bytes};
bytes({error, Reason}) -> {error, text(Reason)}.

port({ok, {_, Port}}) -> {ok, Port};
port({error, Reason}) -> {error, text(Reason)}.

endpoint({ok, {Ip, Port}}) ->
    {ok, iolist_to_binary([inet:ntoa(Ip), ":", integer_to_list(Port)])};
endpoint({error, Reason}) -> {error, text(Reason)}.

%% Reasons as short text: `closed`, `timeout`, `econnrefused`, and for TLS
%% the alert, such as `unknown_ca` or `handshake_failure`.
text(closed) -> <<"closed">>;
text(timeout) -> <<"timeout">>;
text(enotconn) -> <<"closed">>;
text({tls_alert, {Alert, _}}) -> atom_to_binary(Alert);
text({options, _}) -> <<"invalid options">>;
text(Reason) when is_atom(Reason) -> atom_to_binary(Reason);
text(_) -> <<"failed">>.

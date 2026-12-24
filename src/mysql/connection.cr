require "socket"
require "openssl"

class MySql::Connection < DB::Connection
  class PacketError < Exception; end

  def driver_name : String
    "mysql"
  end

  enum SSLMode
    Disabled
    Preferred
    Required
    VerifyCA
    VerifyIdentity
  end
  record SSLOptions, mode : SSLMode, key : Path? = nil, cert : Path? = nil, ca : Path? = nil do
    def self.from_params(params : URI::Params)
      mode =
        if mode_param = params["ssl-mode"]?
          SSLMode.parse(mode_param)
        else
          SSLMode::Preferred
        end

      # NOTE: Passing paths prefixed with ~/ or ./ seems to not work with OpenSSL
      # we we expand the provided path.
      key = (params["ssl-key"]?).try { |v| Path[v].expand(home: true) }
      cert = (params["ssl-cert"]?).try { |v| Path[v].expand(home: true) }
      ca = (params["ssl-ca"]?).try { |v| Path[v].expand(home: true) }

      SSLOptions.new(mode: mode, key: key, cert: cert, ca: ca)
    end

    def build_context : OpenSSL::SSL::Context::Client
      ctx = OpenSSL::SSL::Context::Client.new

      ctx.verify_mode =
        case mode
        when SSLMode::VerifyCA, SSLMode::VerifyIdentity
          OpenSSL::SSL::VerifyMode::PEER
        else
          OpenSSL::SSL::VerifyMode::NONE
        end

      ctx.certificate_chain = cert.to_s if cert = @cert
      ctx.private_key = key.to_s if key = @key
      ctx.ca_certificates = ca.to_s if ca = @ca

      ctx
    end
  end

  record Options,
    transport : URI,
    username : String?,
    password : String?,
    initial_catalog : String?,
    charset : String,
    ssl_options : SSLOptions,
    connect_timeout : ::Time::Span? = nil do
    def self.from_uri(uri : URI) : Options
      params = uri.query_params
      initial_catalog = params["database"]?

      if (host = uri.hostname) && !host.blank?
        port = uri.port || 3306
        transport = URI.new("tcp", host, port)

        # for tcp socket we support the first component to be the database
        # but the query string takes precedence because it's more explicit
        if initial_catalog.nil? && (path = uri.path) && path.size > 1
          initial_catalog = path[1..-1]
        end
      else
        transport = URI.new("unix", nil, nil, uri.path)
      end

      username = uri.user
      password = uri.password

      charset = params.fetch "encoding", Collations.default_collation

      # Bounds the TCP connect only, not the handshake read: this mirrors
      # PyMySQL 2.2.8, which passes connect_timeout to socket.create_connection
      # and then resets the socket timeout to read_timeout (nil by default) for
      # everything after - so a server that accepts and never sends its greeting
      # blocks a PyMySQL client too (live-verified against ansible-core 2.21.6,
      # krikri issue #1961).
      connect_timeout = params["connect_timeout"]?.try do |raw|
        seconds = raw.to_i?
        seconds && seconds > 0 ? seconds.seconds : nil
      end

      Options.new(
        transport: transport,
        username: username, password: password,
        initial_catalog: initial_catalog, charset: charset,
        ssl_options: SSLOptions.from_params(params),
        connect_timeout: connect_timeout
      )
    end
  end

  @server_version : String = ""

  def initialize(options : ::DB::Connection::Options, mysql_options : ::MySql::Connection::Options)
    super(options)
    @socket = uninitialized UNIXSocket | TCPSocket | OpenSSL::SSL::Socket::Client
    # The handshake's auth nonce, kept for caching_sha2_password full
    # authentication (the scramble of the password is keyed with it).
    @auth_nonce = Bytes.empty

    begin
      charset_id = Collations.id_for_collation(mysql_options.charset).to_u8

      transport = mysql_options.transport
      hostname = nil
      @socket =
        case transport.scheme
        when "tcp"
          hostname = transport.host || raise "Missing host in transport #{transport}"
          begin
            TCPSocket.new(hostname, transport.port, connect_timeout: mysql_options.connect_timeout)
          rescue ex : IO::TimeoutError
            # The marker lets an embedder tell a connect-timeout refusal from
            # any other IO failure; crystal-db's ConnectionRefused would
            # otherwise drop it and the expiry would be indistinguishable
            # from a socket that never came up at all.
            raise DB::ConnectionRefused.new("MySQL connection timed out", cause: ex)
          end
        when "unix"
          UNIXSocket.new(transport.path)
        else
          raise "Transport not supported #{transport}"
        end

      handshake = read_packet(Protocol::HandshakeV10)
      @auth_nonce = handshake.auth_plugin_data
      @server_version = handshake.version

      handshake_response = Protocol::HandshakeResponse41.new(mysql_options.username, mysql_options.password, mysql_options.initial_catalog, handshake.auth_plugin_data, charset_id, handshake.auth_plugin_name)
      seq = 1

      if mysql_options.ssl_options.mode != SSLMode::Disabled &&
         # socket connection will not use ssl for preferred
         !(transport.scheme == "unix" && mysql_options.ssl_options.mode == SSLMode::Preferred)
        write_packet(seq) do |packet|
          handshake_response.write_ssl_request(packet)
        end
        seq += 1
        ctx = mysql_options.ssl_options.build_context
        @socket = OpenSSL::SSL::Socket::Client.new(@socket, context: ctx, sync_close: true, hostname: hostname)
        # NOTE: If ssl_options.mode is Preferred we should fallback to non-ssl socket if the ssl setup failed
        # if we do so, we should warn at least. Making Preferred behave as Required is a safer option
        # so the user would need to explicitly choose Disabled to avoid the ssl setup.
      end

      write_packet(seq) do |packet|
        handshake_response.write(packet)
      end

      authenticate(mysql_options)
    rescue IO::Error
      raise DB::ConnectionRefused.new
    end
  end

  # Handles whatever the server sends back after the initial handshake
  # response: an OK packet ends this (auth succeeded); an AuthSwitchRequest
  # (status 0xFE) means the account needs a different plugin than the one
  # we guessed, so recompute and resend using its own nonce; AuthMoreData
  # (status 0x01) is caching_sha2_password's own sub-protocol - 0x03 means
  # the fast-path challenge-response already succeeded and the real OK is
  # the very next packet, 0x04 means "full authentication required" (the
  # server hasn't cached this account's auth info yet), answered by
  # sending the plaintext password once the channel is already secure
  # (TLS or a unix socket - both are already encrypted/local, so a
  # plaintext password over them is the documented, correct MySQL
  # protocol response, not a shortcut); a plain, non-secured TCP
  # connection instead asks the server for its public key and answers with
  # the password RSA-OAEP-encrypted against it, exactly like PyMySQL and
  # mysql2 do, so only ciphertext ever crosses the wire.
  private def authenticate(mysql_options : ::MySql::Connection::Options)
    loop do
      responded = false

      read_ok_or_err do |packet, status|
        responded = true
        reply_seq = packet.seq.to_i32 + 1

        case status
        when 0xFE
          switch = Protocol::AuthSwitchRequest.read(packet)
          @auth_nonce = switch.auth_plugin_data
          response = mysql_options.password.try { |pw| Protocol::Auth.scramble(switch.plugin_name, pw, switch.auth_plugin_data) } || Bytes.new(0)

          write_packet(reply_seq) { |p| p.write(response) }
        when 0x01
          sub_status = packet.read_byte!

          case sub_status
          when 0x03
            # fast_auth success - the server's real OK/ERR follows as the
            # very next packet, nothing to send back.
          when 0x04
            secure = @socket.is_a?(OpenSSL::SSL::Socket::Client) || mysql_options.transport.scheme == "unix"

            if secure
              write_packet(reply_seq) do |p|
                p << (mysql_options.password || "")
                p.write_byte 0_u8
              end
            else
              # No secure channel: ask the server for its public key (0x02),
              # then answer with the password RSA-OAEP-encrypted against it -
              # the same exchange PyMySQL/mysql2 do. Only the ciphertext (and
              # the server's own public key) ever crosses the wire.
              write_packet(reply_seq) { |p| p.write_byte 0x02_u8 }

              key_seq = 0
              pem = nil.as(String?)
              read_ok_or_err do |key_packet, key_status|
                key_seq = key_packet.seq.to_i32 + 1
                unless key_status == 0x01
                  raise "unexpected packet #{key_status} while requesting the server public key"
                end
                buffer = Bytes.new(key_packet.remaining_bytes)
                key_packet.read(buffer)
                pem = String.new(buffer)
              end
              raise "the server did not send a public key" unless pem

              write_packet(key_seq) { |p| p.write(Protocol::Auth.encrypt_password(mysql_options.password, @auth_nonce, pem.not_nil!)) }
            end
          else
            raise "unexpected caching_sha2_password AuthMoreData status #{sub_status}"
          end
        else
          raise "packet #{status} not implemented"
        end
      end

      break unless responded
    end
  end

  def do_close
    super

    begin
      write_packet do |packet|
        Protocol::Quit.new.write(packet)
      end
      @socket.close
    rescue
    end
  end

  # :nodoc:
  def read_ok_or_err(&)
    read_packet do |packet|
      raise_if_err_packet(packet) do |status|
        yield packet, status
      end
    end
  end

  # :nodoc:
  def read_packet(&)
    packet = build_read_packet
    begin
      yield packet
    ensure
      packet.discard
    end
  end

  # :nodoc:
  def read_packet(protocol_packet_type)
    read_packet do |packet|
      return protocol_packet_type.read(packet)
    end
    raise "unable to read packet"
  end

  # :nodoc:
  def build_read_packet
    ReadPacket.new(@socket, self)
  end

  # :nodoc:
  def write_packet(seq = 0, &)
    content = IO::Memory.new
    yield WritePacket.new(content, self)
    bytesize = content.bytesize

    packet = IO::Memory.new
    3.times do
      packet.write_byte (bytesize & 0xff_u8).to_u8
      bytesize >>= 8
    end
    packet.write_byte seq.to_u8

    packet << content

    @socket << packet
    @socket.flush
  end

  # :nodoc:
  def handle_err_packet(packet)
    error_code = packet.read_fixed_int(2)
    packet.read_byte_array(6)
    message = packet.read_string

    # https://dev.mysql.com/doc/mysql-errors/8.0/en/server-error-reference.html
    # https://dev.mysql.com/doc/mysql-errors/8.0/en/client-error-reference.html
    # Error 1053: Server shutdown in progress
    # Error 1152: Aborted connection to db user
    # Error 1927: Connection was killed
    # Error 2006: MySQL server has gone away
    # Error 2013: Lost connection to MySQL server during query
    case error_code
    when 1053, 1152, 1927, 2006, 2013
      raise DB::ConnectionLost.new(self, PacketError.new(message))
    else
      raise PacketError.new(message)
    end
  end

  # :nodoc:
  def raise_if_err_packet(packet)
    raise_if_err_packet(packet) do |status|
      raise "unexpected packet #{status}"
    end
  end

  # :nodoc:
  def raise_if_err_packet(packet, &)
    status = packet.read_byte!
    if status == 255
      handle_err_packet packet
    end

    yield status if status != 0

    status
  end

  # :nodoc:
  def read_column_definitions(target, column_count)
    # Parse column definitions
    # http://dev.mysql.com/doc/internals/en/com-query-response.html#packet-Protocol::ColumnDefinition
    column_count.times do
      self.read_packet do |packet|
        catalog = packet.read_lenenc_string
        schema = packet.read_lenenc_string
        table = packet.read_lenenc_string
        org_table = packet.read_lenenc_string
        name = packet.read_lenenc_string
        org_name = packet.read_lenenc_string
        next_length = packet.read_lenenc_int # length of fixed-length fields, always 0x0c
        raise "Unexpected next_length value: #{next_length}." unless next_length == 0x0c
        character_set = packet.read_fixed_int(2).to_u16!
        column_length = packet.read_fixed_int(4).to_u32!
        column_type = packet.read_fixed_int(1).to_u8!
        flags = packet.read_fixed_int(2).to_u16!
        decimal = packet.read_fixed_int(1).to_u8!
        filler = packet.read_fixed_int(2).to_u16! # filler [00] [00]
        raise "Unexpected filler value #{filler}" unless filler == 0x0000

        target << ColumnSpec.new(catalog, schema, table, org_table, name, org_name, character_set, column_length, column_type, flags, decimal)
      end
    end

    if column_count > 0
      self.read_packet do |eof_packet|
        eof_packet.read_byte # TODO assert EOF Packet
      end
    end
  end

  # :inherit:
  #
  # MariaDB reports a version containing `MariaDB` (e.g. `"12.2.2-MariaDB-ubu2404"`), MySQL doesn't.
  def server_name : String?
    @server_version.includes?("MariaDB") ? "MariaDB" : "MySQL"
  end

  # :inherit:
  def server_version : String?
    @server_version
  end

  def build_prepared_statement(query) : MySql::Statement
    MySql::Statement.new(self, query)
  end

  def build_unprepared_statement(query) : MySql::UnpreparedStatement
    MySql::UnpreparedStatement.new(self, query)
  end
end

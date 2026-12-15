require "socket"
require "openssl"
require "base64"

# NTLM 認証 (NTLM2 Session Response) を要求するテスト用の HTTP プロキシ
#
# - Proxy-Authorization が NTLM でなければ 407 (Proxy-Authenticate: NTLM) を返す
# - NTLM Type 1 には Type 2 (チャレンジ) を 407 で返す
# - NTLM Type 3 を NTLMReference で検証し、正しければ
#   - CONNECT なら 200 を返してトンネルする
#   - それ以外なら 200 を返す (本文は "proxied: <URL>")
#   正しくなければ 403 を返す
class FakeNTLMProxy
  FLAGS = 0x00000001 | 0x00000004 | 0x00000200 | 0x00080000 # UNICODE | REQUEST_TARGET | NTLM | NTLM2_KEY

  attr_reader :port, :log

  def initialize(user:, password:, target_name: "DOMAIN", extra_authenticate_headers: [])
    @user = user
    @password = password
    @target_name = target_name
    @extra_authenticate_headers = extra_authenticate_headers
    @log = Queue.new
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @threads = []
  end

  def start
    @threads << Thread.new do
      loop do
        client = @server.accept
        @threads << Thread.new(client) {|c| handle(c) }
      end
    rescue IOError, Errno::EBADF
      nil
    end
    self
  end

  def stop
    @server.close
    @threads.each(&:kill)
  end

  def log_entries
    entries = []
    entries << @log.pop until @log.empty?
    entries
  end

  private

  def handle(client)
    challenge = nil
    loop do
      request_line = client.gets or break
      headers = read_headers(client)
      client.read(headers["content-length"].to_i) if headers["content-length"]
      method, target, = request_line.split(" ")
      auth = headers["proxy-authorization"]

      case auth
      when /\ANTLM (\S+)\z/
        message = Base64.decode64(Regexp.last_match(1))
        case message[8, 4].unpack1("V")
        when 1
          @log << [method, :type1]
          challenge = Random.bytes(8)
          respond(client, 407, "challenge", "Proxy-Authenticate" => "NTLM #{Base64.strict_encode64(type2(challenge))}")
        when 3
          @log << [method, :type3]
          if challenge && valid_type3?(message, challenge)
            if method == "CONNECT"
              client.write("HTTP/1.1 200 Connection established\r\n\r\n")
              tunnel(client, target)
              return
            end
            respond(client, 200, "proxied: #{target}")
          else
            respond(client, 403, "forbidden", "Connection" => "close")
            break
          end
        end
      else
        @log << [method, auth ? auth.split(" ").first.downcase.to_sym : :none]
        respond(client, 407, "authentication required",
                "Proxy-Authenticate" => ["NTLM", *@extra_authenticate_headers])
      end
    end
  rescue IOError, SystemCallError
    nil
  ensure
    client.close unless client.closed?
  end

  def read_headers(io)
    headers = {}
    while (line = io.gets) && line != "\r\n"
      k, v = line.chomp.split(":", 2)
      headers[k.downcase] = v.strip
    end
    headers
  end

  def respond(client, code, body, headers = {})
    reason = {200 => "OK", 403 => "Forbidden", 407 => "Proxy Authentication Required"}.fetch(code)
    lines = ["HTTP/1.1 #{code} #{reason}", "Content-Type: text/plain", "Content-Length: #{body.bytesize}"]
    headers.each {|k, v| Array(v).each {|vv| lines << "#{k}: #{vv}" } }
    client.write("#{lines.join("\r\n")}\r\n\r\n#{body}")
  end

  def type2(challenge)
    target = @target_name.encode("UTF-16LE").b
    header = "NTLMSSP\0".b +
             [2].pack("V") +
             [target.bytesize, target.bytesize, 48].pack("vvV") +
             [FLAGS].pack("V") +
             challenge +
             ("\0" * 8) +
             [0, 0, 48 + target.bytesize].pack("vvV")
    header + target
  end

  def field(message, offset)
    len, _, pos = message[offset, 8].unpack("vvV")
    message[pos, len]
  end

  def valid_type3?(message, challenge)
    lm = field(message, 12)
    nt = field(message, 20)
    domain = field(message, 28).force_encoding("UTF-16LE").encode("UTF-8")
    user = field(message, 36).force_encoding("UTF-16LE").encode("UTF-8")
    expected = NTLMReference.ntlm2_session_response(@password, challenge, lm[0, 8])

    user == @user && domain == @target_name && nt == expected
  end

  def tunnel(client, target)
    host, port = target.split(":")
    upstream = TCPSocket.new(host, port.to_i)
    [[client, upstream], [upstream, client]].map {|from, to|
      Thread.new do
        IO.copy_stream(from, to)
      rescue IOError, SystemCallError
        nil
      ensure
        to.close_write rescue nil # rubocop:disable Style/RescueModifier
      end
    }.each(&:join)
  ensure
    upstream&.close
  end
end

# CONNECT の先に置くテスト用の HTTPS サーバ
class FakeHTTPSServer
  attr_reader :port, :certificate

  def initialize
    key = OpenSSL::PKey::RSA.new(2048)
    @certificate = OpenSSL::X509::Certificate.new.tap {|c|
      c.version = 2
      c.serial = 1
      c.subject = c.issuer = OpenSSL::X509::Name.parse("/CN=localhost")
      c.public_key = key.public_key
      c.not_before = Time.now - 60
      c.not_after = Time.now + 3600
      ef = OpenSSL::X509::ExtensionFactory.new(c, c)
      c.add_extension(ef.create_extension("subjectAltName", "DNS:localhost"))
      c.sign(key, OpenSSL::Digest.new("SHA256"))
    }
    context = OpenSSL::SSL::SSLContext.new
    context.cert = @certificate
    context.key = key
    @tcp = TCPServer.new("127.0.0.1", 0)
    @port = @tcp.addr[1]
    @server = OpenSSL::SSL::SSLServer.new(@tcp, context)
  end

  def cert_store
    OpenSSL::X509::Store.new.tap {|s| s.add_cert(@certificate) }
  end

  def start
    @thread = Thread.new do
      loop do
        sock = @server.accept
        Thread.new(sock) do |s|
          s.gets
          nil while (line = s.gets) && line != "\r\n"
          s.write("HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nhello over tls")
        rescue IOError, SystemCallError, OpenSSL::SSL::SSLError
          nil
        ensure
          s.close
        end
      rescue OpenSSL::SSL::SSLError
        next
      end
    rescue IOError, Errno::EBADF
      nil
    end
    self
  end

  def stop
    @tcp.close
    @thread&.kill
  end
end

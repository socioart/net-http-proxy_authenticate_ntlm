require "timeout"

RSpec.describe Net::HTTP::ProxyAuthenticateNTLM, "NTLM 認証プロキシ経由の通信" do
  let(:password) { "SecREt01" }
  let(:extra_authenticate_headers) { [] }
  let(:proxy) {
    FakeNTLMProxy.new(user: "user", password: password, extra_authenticate_headers: extra_authenticate_headers).start
  }
  let(:https_server) { FakeHTTPSServer.new.start }
  let(:proxy_user) { "DOMAIN\\user" }
  let(:proxy_password) { password }

  around do |example|
    enabled = described_class.enabled?
    described_class.enabled = true
    Timeout.timeout(20) { example.run }
  ensure
    described_class.enabled = enabled
    proxy.stop
    https_server.stop
  end

  def http_get(host, port, path, use_ssl: false)
    http = Net::HTTP.new(host, port, "127.0.0.1", proxy.port, proxy_user, proxy_password)
    http.open_timeout = 5
    http.read_timeout = 5
    if use_ssl
      http.use_ssl = true
      http.cert_store = https_server.cert_store
    end
    http.start {|h| h.get(path) }
  end

  shared_examples "NTLM 認証に成功する" do
    it "HTTP: プロキシへのリクエストが NTLM 認証される" do
      res = http_get("example.test", 80, "/foo")
      expect(res.code).to eq "200"
      expect(res.body).to eq "proxied: http://example.test/foo"
      expect(proxy.log_entries).to eq [["GET", :none], ["GET", :type1], ["GET", :type3]]
    end

    it "HTTPS: CONNECT が NTLM 認証されてトンネルできる" do
      res = http_get("localhost", https_server.port, "/", use_ssl: true)
      expect(res.code).to eq "200"
      expect(res.body).to eq "hello over tls"
      expect(proxy.log_entries).to eq [["CONNECT", :basic], ["CONNECT", :type1], ["CONNECT", :type3]]
    end
  end

  context "ユーザが DOMAIN\\user 形式のとき" do
    include_examples "NTLM 認証に成功する"
  end

  context "ユーザが user@DOMAIN 形式のとき" do
    let(:proxy_user) { "user@DOMAIN" }

    include_examples "NTLM 認証に成功する"
  end

  context "Proxy-Authenticate ヘッダが NTLM 以外にもあるとき" do
    let(:extra_authenticate_headers) { ['Basic realm="proxy"', "Negotiate"] }

    include_examples "NTLM 認証に成功する"
  end

  context "パスワードが間違っているとき" do
    let(:proxy_password) { "wrong" }

    it "HTTP: 403 を返す" do
      expect(http_get("example.test", 80, "/").code).to eq "403"
    end

    it "HTTPS: CONNECT の失敗で Net::HTTPClientException" do
      expect { http_get("localhost", https_server.port, "/", use_ssl: true) }
        .to raise_error(Net::HTTPClientException) {|e| expect(e.response.code).to eq "403" }
    end
  end

  context "無効化されているとき" do
    before { described_class.enabled = false }

    it "HTTP: 標準の net/http の動作 (Basic 認証) になり 407 をそのまま返す" do
      expect(http_get("example.test", 80, "/").code).to eq "407"
      expect(proxy.log_entries).to eq [["GET", :basic]]
    end
  end
end

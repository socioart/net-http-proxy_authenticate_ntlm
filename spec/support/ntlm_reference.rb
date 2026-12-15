require "openssl"

# テストで期待値を計算するための NTLM の参照実装 (ntlm-http に依存しない)
module NTLMReference
  module_function

  def nt_hash(password)
    OpenSSL::Digest.new("MD4").digest(password.encode("UTF-16LE").b)
  end

  # 7 バイトを 8 バイトの DES 鍵に展開する (パリティビットは OpenSSL が無視するので 0)
  def des_key(key7)
    [key7.unpack1("B*").scan(/.{7}/).map {|bits| "#{bits}0" }.join].pack("B*")
  end

  def des_ecb(key7, data)
    cipher = OpenSSL::Cipher.new("des-ecb")
    cipher.encrypt
    cipher.padding = 0
    cipher.key = des_key(key7)
    cipher.update(data) + cipher.final
  end

  # NTLM2 Session Response (NTLMv1 + extended session security)
  def ntlm2_session_response(password, server_challenge, client_challenge)
    hash = nt_hash(password).ljust(21, "\0".b)
    session_hash = OpenSSL::Digest.new("MD5").digest(server_challenge + client_challenge)[0, 8]
    [0, 7, 14].map {|i| des_ecb(hash[i, 7], session_hash) }.join
  end
end

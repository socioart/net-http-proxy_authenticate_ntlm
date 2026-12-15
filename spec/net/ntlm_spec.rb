# 期待値は "The NTLM Authentication Protocol and Security Support Provider" (davenport) の例
# パスワード SecREt01, サーバチャレンジ 0x0123456789abcdef, クライアントチャレンジ 0xffffff0011223344
RSpec.describe Net::NTLM do
  let(:password) { "SecREt01" }
  let(:challenge) { ["0123456789abcdef"].pack("H*") }
  let(:client_challenge) { ["ffffff0011223344"].pack("H*") }

  it "MD4 と DES が使える (OpenSSL 3 の legacy プロバイダ)" do
    expect { OpenSSL::Digest.new("MD4") }.not_to raise_error
    expect { OpenSSL::Cipher.new("des-ecb") }.not_to raise_error
  end

  describe ".ntlm_hash" do
    it "NT ハッシュを計算する" do
      expect(described_class.ntlm_hash(password).unpack1("H*")).to eq "cd06ca7c7e10c99b1d33b7485a2ed808"
    end
  end

  describe ".apply_des" do
    it "鍵ごとに独立して暗号化する (前の鍵の結果に影響されない)" do
      keys = described_class.gen_keys("\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e".b)
      both = described_class.apply_des(challenge, keys)
      second_only = described_class.apply_des(challenge, keys[1, 1])
      expect(both[1]).to eq second_only[0]
    end

    it "同じ入力に対して毎回同じ結果を返す" do
      keys = described_class.gen_keys(described_class.ntlm_hash(password).ljust(21, "\0"))
      expect(described_class.apply_des(challenge, keys)).to eq described_class.apply_des(challenge, keys)
    end
  end

  describe ".lm_response" do
    it "LM レスポンスを計算する" do
      res = described_class.lm_response(lm_hash: described_class.lm_hash(password), challenge: challenge)
      expect(res.unpack1("H*")).to eq "c337cd5cbd44fc9782a667af6d427c6de67c20c2d3e77c56"
    end
  end

  describe ".ntlm_response" do
    it "NTLM レスポンスを計算する" do
      res = described_class.ntlm_response(ntlm_hash: described_class.ntlm_hash(password), challenge: challenge)
      expect(res.unpack1("H*")).to eq "25a98c1c31e81847466b29b2df4680f39958fb8c213a9cc6"
    end
  end

  describe ".ntlm2_session" do
    it "NTLM2 Session Response を計算する" do
      lm, nt = described_class.ntlm2_session(
        {ntlm_hash: described_class.ntlm_hash(password), challenge: challenge},
        {client_challenge: client_challenge},
      )
      expect(lm.unpack1("H*")).to eq "ffffff0011223344#{"0" * 32}"
      expect(nt.unpack1("H*")).to eq "10d550832d12b2ccb79d5ad1f4eed3df82aca4c3681dd455"
    end
  end

  describe "Message::Type2#response" do
    it "NTLM2_KEY フラグ付きのチャレンジに正しい Type 3 を返す" do
      proxy = FakeNTLMProxy.new(user: "user", password: password)
      type2 = Net::NTLM::Message::Type2.parse(proxy.send(:type2, challenge))
      type3 = type2.response({user: "user", password: password}, {client_challenge: client_challenge})
      message = type3.serialize

      expect(proxy.send(:field, message, 20).unpack1("H*")).to eq "10d550832d12b2ccb79d5ad1f4eed3df82aca4c3681dd455"
      expect(proxy.send(:valid_type3?, message, challenge)).to eq true
    end
  end

  describe NTLMReference do
    it "テスト用の参照実装も既知の値と一致する" do
      expect(NTLMReference.nt_hash(password).unpack1("H*")).to eq "cd06ca7c7e10c99b1d33b7485a2ed808"
      expect(NTLMReference.ntlm2_session_response(password, challenge, client_challenge).unpack1("H*"))
        .to eq "10d550832d12b2ccb79d5ad1f4eed3df82aca4c3681dd455"
    end
  end
end

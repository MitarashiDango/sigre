# Sigre

## これは何？

HTTP リクエスト／レスポンスへの署名付与、および付与されている署名の検証を行うライブラリー<br />

以下の仕様に対応予定

- [HTTP Signatures (draft-cavage-http-signatures-12)](https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12)
  - 現在実装中。(公開インターフェースはまだ安定していないため、今後大幅に変更される可能性あり。)
- [HTTP Message Signatures (RFC9421)](https://datatracker.ietf.org/doc/html/rfc9421)

## クイックスタート

署名には `CavageSigner`、検証には `CavageVerifier` を使用します。

```go
signer := sigre.NewCavageSigner()
err := signer.SignRequest(
	req,
	sigre.SigningKey{Metadata: metadata, PrivateKey: privateKey},
	sigre.CavageSignaturePlacementSignature,
	nil,
)
```

サーバーが受信したリクエストの署名は、次のように検証します。`RequiredHeaders` を指定しないと、メソッドとパスが署名対象に含まれていない署名も受理されます。

```go
verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{
	RequiredHeaders: []string{sigre.CavageRequestTarget},
})
if err != nil {
	return err
}
signature, err := verifier.ParseRequest(req)
if err != nil {
	return err
}
verificationKey, ok := trustedKeys[signature.KeyID()]
if !ok {
	return errors.New("keyId could not be resolved to a trusted key")
}
return verifier.Verify(signature, verificationKey)
```

レスポンスへの署名、HMAC、`Digest` の照合、互換性設定などの使い方は、[パッケージの文書](https://pkg.go.dev/github.com/MitarashiDango/sigre)と [`example_test.go`](./example_test.go) の実行例を参照してください。

## ライセンスは？

MIT License

<div align="center">

# xmldsig

**Assine documentos fiscais brasileiros em Java e confira a integridade do elemento assinado.**

[![Java 25+](https://img.shields.io/badge/Java-25%2B-1f5e86?style=flat-square)](pom.xml)
[![Maven](https://img.shields.io/badge/Maven-3.9%2B-9b3154?style=flat-square)](CONTRIBUTING.md)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-28785c?style=flat-square)](LICENSE)

[English](README.md) · [Primeiros passos](#primeiros-passos) · [Análise técnica](docs/ANALISE_CODEBASE.md) · [Guia de integração em inglês](docs/USAGE.md)

</div>

Carregue o certificado uma vez e compartilhe um `XmlSigner` entre as threads da aplicação.
Você pode assinar bytes, texto ou streams e alterar o DOM antes de calcular a assinatura.
A verificação usa o certificado incluído no próprio XML e dispensa uma instância do assinador.

```java
XmlSigner signer = XmlSigner.of(credential);
byte[] signed = signer.sign(xmlBytes);
VerificationResult result = XmlSigner.verifyIntegrity(signed);
```

## Primeiros passos

Com JDK 25 e Maven 3.9 ou superior, execute os [testes de documentos fiscais](src/test/java/io/github/robsonkades/xmldsig/FiscalDocumentSigningTest.java)
na raiz do repositório. Eles usam um certificado PKCS#12 descartável e seis amostras de XML.

```sh
mvn -Dtest=FiscalDocumentSigningTest test
```

Para usar esta versão em outra aplicação, instale o snapshot no repositório Maven local.
Também é possível [usar um snapshot publicado](RELEASING.md#development-snapshots) no Central Portal.

```sh
mvn install
```

Adicione a dependência ao `pom.xml` da aplicação.

```xml
<dependency>
  <groupId>io.github.robsonkades</groupId>
  <artifactId>xmldsig</artifactId>
  <version>1.0.0-SNAPSHOT</version>
</dependency>
```

## Assinar e verificar

O exemplo usa `java.security.KeyStore` e as classes de `io.github.robsonkades.xmldsig`.
Informe o caminho do arquivo PKCS#12 como `Path`, as senhas do repositório e da chave
como `char[]` e o XML como `byte[]`. O [exemplo executável](docs/USAGE.md#run-the-nf-e-example)
usa o certificado de teste.

```java
// Na inicialização, uma vez por certificado
KeyStore store = KeyStore.getInstance(pfxPath.toFile(), storePassword);
SigningCredential credential = SigningCredential.fromKeyStore(store, keyPassword);
XmlSigner signer = XmlSigner.of(credential);

// Para cada documento
byte[] signed = signer.sign(xmlBytes);
VerificationResult result = XmlSigner.verifyIntegrity(signed);
if (!result.valid()) {
    throw new IllegalStateException(result.detail());
}
```

> [!IMPORTANT]
> Um resultado válido confirma a assinatura com a chave incluída no XML. A aplicação precisa
> validar a confiança no certificado e consumir os dados cobertos pela referência. Outros
> campos do documento podem estar fora do elemento assinado.

## Qual elemento recebe a assinatura?

Depois da personalização, o assinador seleciona o **primeiro elemento com o atributo `Id`**
e adiciona `Signature` à raiz. Para que a verificação funcione, coloque o alvo como filho
direto da raiz e use um `Id` único e não vazio. Veja a referência nesta NF-e simplificada.

```xml
<NFe xmlns="http://www.portalfiscal.inf.br/nfe">
  <infNFe Id="NFe123">…</infNFe>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
    <SignedInfo>…<Reference URI="#NFe123">…</Reference></SignedInfo>
    …
  </Signature>
</NFe>
```

| Leiaute testado | Elemento assinado | Exemplo de XML |
| --- | --- | --- |
| NF-e e NFC-e | `infNFe` | [Modelo 55](src/test/resources/fiscal/nfe.xml) · [Modelo 65](src/test/resources/fiscal/nfce.xml) |
| CT-e | `infCte` | [CT-e](src/test/resources/fiscal/cte.xml) |
| MDF-e | `infMDFe` | [MDF-e](src/test/resources/fiscal/mdfe.xml) |
| NFS-e nacional | `infNFSe` | [NFS-e](src/test/resources/fiscal/nfse.xml) |
| Evento de NF-e | `infEvento` | [Evento](src/test/resources/fiscal/evento-nfe.xml) |

Os testes cobrem a estrutura e a integridade da assinatura. A validação por XSD e a
homologação junto ao autorizador fiscal são etapas separadas.

## Cuidados na integração

- **Certificados.** Se o repositório contiver várias chaves, selecione o alias com
  `SigningCredential.fromKeyStore(store, keyPassword, alias)`.
- **Tamanho.** Por padrão, cada entrada pode ter até **8 MiB**. A verificação inclui o
  tamanho da assinatura. Reserve espaço para ela ao configurar `XmlLimits`.
- **Concorrência.** Compartilhe a mesma instância de `XmlLimits` entre assinatura e verificação
  para limitar o total de operações simultâneas. Ao atingir o limite, a próxima chamada lança
  `RejectedExecutionException`.
- **Formato.** O assinador usa RSA-SHA1 e digest SHA-1. Confirme se o destinatário aceita esse
  perfil. A minificação é opcional e pode alterar espaços significativos.
- **Falhas.** Consulte `result.valid()` e `result.detail()` para uma assinatura recusada.
  XML malformado, entrada acima do limite ou falha no processamento podem lançar `XmlSignatureException`.

[Análise técnica](docs/ANALISE_CODEBASE.md) · [Gerar Javadoc](CONTRIBUTING.md#generate-javadoc) · [Benchmarks](benchmarks/README.md) · [Como contribuir](CONTRIBUTING.md)

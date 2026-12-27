# Análise técnica do xmldsig

[Visão geral](../README.pt-BR.md) · [Integração](USAGE.md) · [Testes e build](../CONTRIBUTING.md) · [Medições](../benchmarks/README.md) · [Histórico](historico/analise-2026-09-19.md)

**Revisão de 27 de dezembro de 2026.** O escopo inclui a árvore de trabalho baseada em
`32d1fe4` e as alterações locais do projeto `1.0.0-SNAPSHOT`. A [análise de setembro](historico/analise-2026-09-19.md)
partiu de `23e0e76` e avaliou mudanças diferentes. Os identificadores A01 a A17 abaixo
permitem comparar os dois registros.

## Resultado da revisão

O build conjunto passou nos **66 testes JUnit** e nos **21 cenários funcionais do JMH**.
A assinatura e a verificação funcionaram com a NF-e de exemplo tanto no classpath quanto
em uma aplicação modular com as APIs Jakarta adicionais.

Três decisões afetam diretamente quem integra a biblioteca.

1. **Escolha do conteúdo.** A assinatura usa o primeiro `Id` após as personalizações.
   A verificação procura o identificador indicado pela referência. A aplicação precisa
   conferir se o elemento consumido é o elemento esperado para aquele documento.
2. **Confiança.** O verificador usa a chave pública do certificado incluído no XML.
   O consumidor responde pela confiança no certificado, pela identidade do emissor e
   pelas regras fiscais aplicáveis.
3. **Capacidade.** O limite padrão é de 8 MiB por entrada. A verificação inclui o tamanho
   da assinatura. O controle de concorrência só se aplica às chamadas que compartilham
   uma instância de `XmlLimits` com limite de operações.

## Como os dados percorrem a biblioteca

```mermaid
flowchart TD
    A["XML de entrada"] --> B["XmlLimits e XmlParser"]
    B --> C{"Operação"}
    C -->|Assinar| D["DocumentCustomizer opcional"]
    D --> E["Primeiro elemento com Id"]
    K["SigningCredential"] --> F["XmlSigner gera a assinatura"]
    E --> F
    F --> G["DomSerializer escreve UTF-8"]
    C -->|Verificar| H["SignaturePolicy examina a estrutura"]
    H --> I["XmlSigner confere a referência e a assinatura"]
    I --> J["VerificationResult"]
```

O diagrama mostra o fluxo normal. Uma falha de leitura, de análise do XML ou do provedor
pode interromper a operação com `XmlSignatureException`. Uma assinatura ausente, uma
rejeição explícita da política ou um valor divergente produzem um resultado inválido.
O [guia de diagnóstico](USAGE.md#troubleshooting) separa esses casos.

### Assinatura e serialização

[SigningCredential](../src/main/java/io/github/robsonkades/xmldsig/SigningCredential.java)
mantém a chave e uma cópia imutável da lista de certificados, com o certificado do titular
na primeira posição. [XmlSigner](../src/main/java/io/github/robsonkades/xmldsig/XmlSigner.java)
guarda a chave e o certificado do titular em Base64. Cada operação cria seu próprio DOM,
sua fábrica XMLDSig e seu contexto de assinatura.

O assinador acrescenta `Signature` à raiz. A referência usa as transformações de assinatura
envelopada e canonicalização inclusiva sem comentários. A assinatura usa RSA-SHA1 e o
digest usa SHA-1. O verificador também admite RSA-SHA256 e SHA-256. Consulte o
[perfil completo](USAGE.md#signature-profile) ao avaliar outro leiaute.

[DomSerializer](../src/main/java/io/github/robsonkades/xmldsig/DomSerializer.java) escreve
o elemento raiz e seus descendentes em UTF-8, sem declaração XML. Mantém CDATA e instruções
de processamento internas e omite comentários. Em streams, usa blocos de 8 KiB, faz `flush`
ao concluir e mantém os recursos do chamador abertos. Uma falha de escrita pode deixar uma
saída parcial.

### Verificação

[SignaturePolicy](../src/main/java/io/github/robsonkades/xmldsig/SignaturePolicy.java) verifica
a estrutura antes de o provedor decodificar os certificados. A subárvore de `Signature` pode
conter até 256 nós, 131.072 unidades UTF-16 nos valores dos nós e atributos e oito elementos
de certificado. Esses limites são fixos e independem do tamanho máximo da entrada.

Depois de ler a assinatura, `XmlSigner` confere os algoritmos, a ordem das transformações,
a unicidade do `Id` referenciado e o pai comum do alvo e da assinatura. O seletor usa o
primeiro certificado X.509 encontrado e rejeita módulos RSA com menos de 1.024 bits.
[VerificationResult](../src/main/java/io/github/robsonkades/xmldsig/VerificationResult.java)
expõe `valid()` e `detail()`. O resultado não identifica o nó de negócio nem valida a cadeia
de certificação.

### Memória e concorrência

| Recurso | Comportamento observado no código |
| --- | --- |
| [XmlLimits](../src/main/java/io/github/robsonkades/xmldsig/XmlLimits.java) | Mede a entrada antes da personalização. Em texto, considera os bytes UTF-8. Em streams, pode consumir um byte adicional para detectar excesso. |
| Operações simultâneas | Com um limite explícito, cada operação reserva uma vaga até o fim, inclusive durante o `flush`. Se todas estiverem ocupadas, a nova chamada lança `RejectedExecutionException` antes da leitura. |
| [XmlParser](../src/main/java/io/github/robsonkades/xmldsig/XmlParser.java) | Rejeita DTDs. Separa os parsers ociosos por tamanho, com corte em 64 KiB e até quatro instâncias na fila de entradas grandes. Descarta o parser após falha ou entrada acima de 2 MiB. |
| Saída em bytes ou texto | Pode reutilizar um único array temporário de até 2 MiB. Se estiver ocupado ou for insuficiente, o serializador pode calcular o tamanho exato e executar outra passagem. A região usada é limpa antes da devolução. |

O teto de entrada deixa de fora o espaço ocupado pelo DOM, pelas alterações do customizador
e pela saída. Para escolher o limite simultâneo, compare documentos com muitos elementos
e documentos com blocos grandes de texto. O [guia de benchmarks](../benchmarks/README.md)
descreve os dois cenários.

## Situação dos achados anteriores

A tabela separa os comportamentos cobertos por testes das condições que ainda dependem do
consumidor ou de uma alteração no projeto. Os códigos remetem ao [relatório histórico](historico/analise-2026-09-19.md).

| ID | Tema | Situação nesta versão |
| --- | --- | --- |
| A01 | Referência local | A política exige uma referência `#Id` e procura um único elemento correspondente. O consumidor precisa conferir o alvo esperado pelo leiaute. |
| A02 | Posição do alvo | A verificação exige o mesmo pai para alvo e assinatura. O nome fiscal do elemento e a posição desse pai na árvore ficam fora da checagem. |
| A03 | Instruções de processamento | O serializador as preserva dentro da raiz. [XmlSignerTest](../src/test/java/io/github/robsonkades/xmldsig/XmlSignerTest.java) cobre a alteração do conteúdo assinado. |
| A04 | CDATA e personalização | Há cobertura para o QR Code da NFC-e. O customizador deve produzir um DOM serializável com namespaces válidos. |
| A05 | Codificação de texto | Os métodos que recebem `String` convertem o conteúdo em UTF-8 antes da leitura. Se a declaração indicar outra codificação, use os bytes originais. |
| A06 | Streams | Os testes cobrem a posse dos recursos, o `flush` e a recuperação após falha de leitura. |
| A07 | Escolha durante a assinatura | O primeiro `Id` vazio interrompe a assinatura. Um alvo aninhado pode ser assinado e depois recusado na verificação. |
| A08 | Credenciais | A seleção automática usa a primeira entrada de chave do repositório. A aplicação deve conferir a correspondência entre chave e certificado e selecionar o alias quando necessário. |
| A09 | Minificação | [XmlMinify](../src/main/java/io/github/robsonkades/xmldsig/XmlMinify.java) remove nós de espaço em branco com irmãos de elemento, inclusive em conteúdo misto ou com `xml:space`. |
| A10 | Dependências modulares | O JAR contém o descritor JPMS. Para o Santuario 4.0.4 no module path, inclua Jakarta Activation e XML Bind conforme o [guia](USAGE.md#use-the-module-path). |
| A11 | Visibilidade do DOM | O [descritor](../src/main/moditect/module-info.java) declara `requires java.xml`. Um consumidor modular que usa o DOM deve declarar a mesma dependência. |
| A12 | Assinatura de artefatos | O [POM](../pom.xml) ativa a assinatura GPG somente no perfil `release`. Os builds de desenvolvimento e snapshots dispensam a chave de publicação. |
| A13 | Publicação | O [snapshot](../.github/workflows/snapshot.yml) sai da `master`. A [release](../.github/workflows/release.yml) usa uma tag existente, aguarda validação no Central e cria um rascunho no GitHub. Veja o [guia de publicação](../RELEASING.md). |
| A14 | Benchmarks | O [reator Maven](../benchmarks/reactor.xml) compila biblioteca e JMH juntos. A comparação dos arquivos de classe confirmou a versão usada no JAR dos benchmarks. |
| A15 | Gerador de carga | O [gerador](../src/test/java/io/github/robsonkades/xmldsig/XmlSignerLoadGenerator.java) propaga falhas dos trabalhadores. A duração padrão é zero, ou seja, sem prazo de término. |
| A16 | Concorrência e interoperabilidade | [XmlLimitsTest](../src/test/java/io/github/robsonkades/xmldsig/XmlLimitsTest.java) cobre threads de plataforma e virtuais. [XmlInteropTest](../src/test/java/io/github/robsonkades/xmldsig/XmlInteropTest.java) verifica assinaturas geradas pelo provedor do JDK. |
| A17 | Abrangência fiscal | As [seis amostras](../src/test/resources/fiscal) exercitam estrutura e integridade. A conformidade com XSD e a homologação continuam pendentes para cada integração. |

## Evidências de validação

A revisão usou Windows 11, Temurin 25.0.5.1, Maven 3.9.15 e Santuario 4.0.4.
O build limpo e a instalação de teste usaram cópias isoladas dos fontes atuais.

| Verificação | Resultado local |
| --- | --- |
| Suíte completa | 66 testes em oito classes, sem falhas, erros ou casos ignorados |
| [Documentos fiscais](../src/test/java/io/github/robsonkades/xmldsig/FiscalDocumentSigningTest.java) | Oito casos, incluindo o evento de NF-e e o QR Code em CDATA da NFC-e |
| [Exemplo de integração](USAGE.md#run-the-nf-e-example) | Saída `OK`. A referência do XML gravado correspondeu ao `Id` de `infNFe` |
| Consumidor JPMS | Compilou, personalizou o DOM, assinou e verificou com as dependências descritas no guia |
| JMH | Sete métodos e três entradas por método. Os 21 casos executaram sem falha. As 17 classes da biblioteca coincidiram com as do JAR dos benchmarks |
| Gerador de carga | Execuções com duração limitada em threads de plataforma e virtuais concluíram com assinaturas contabilizadas |

Para repetir a verificação a partir da raiz, execute os comandos abaixo. O primeiro remove
as saídas de builds anteriores. Salve antes os resultados de medições que quiser manter.

```sh
mvn -B -ntp -f benchmarks/reactor.xml clean verify
mvn javadoc:javadoc "-Dmaven.javadoc.failOnWarnings=true"
java -jar benchmarks/target/benchmarks.jar -f 0 -wi 0 -i 1 -r 50ms -foe true
```

A execução curta do JMH confirma que os casos funcionam. Para comparar desempenho, use
[medições com aquecimento, processos independentes e perfil de alocação](../benchmarks/README.md#measure-throughput-and-allocation).

## Próximas verificações por contexto

- **Integração fiscal.** Para cada leiaute adotado, registrar a versão do XSD, o elemento
  referenciado, o algoritmo exigido e o resultado da homologação com uma amostra completa.
- **Dispositivo A3.** Conferir o vínculo entre chave e certificado, testar falhas do provedor
  PKCS#11 e medir a concorrência no equipamento usado pela aplicação.
- **Distribuição modular.** Automatizar o teste com um consumidor JPMS no fluxo de CI e
  avaliar a declaração das dependências Jakarta no projeto.
- **Publicação.** Ensaiar a recuperação após uma falha entre a validação no Central e a criação do rascunho no GitHub.
  Esta revisão não publicou artefatos nem usou credenciais de produção.

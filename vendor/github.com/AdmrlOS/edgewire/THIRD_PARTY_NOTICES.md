# Third-party notices

The Hysteria-derived congestion controller files in internal/cc retain MIT
licensing and their existing copyright headers. Source: apernet/hysteria
commit ca8fbd874fd6ca82413948de6dc5924405e103e1; Copyright 2023 Toby.
Full permission and disclaimer: internal/cc/LICENSE.hysteria.

The separate github.com/AdmrlOS/quic-go dependency v0.64.0-admrl.3
(origin e51d9b753eb68812e6831d9dfa2a019d20ead16c) remains MIT licensed,
Copyright (c) 2016 the quic-go authors & Google, Inc. It is not relicensed
by this SDK. Other Go dependencies remain under their own module licences.
vendor/ holds unmodified copies of the module dependencies (see
vendor/modules.txt), each with its upstream LICENSE file, so SDK CI builds
without network or private-module credentials. Consumers ignore vendor/.

The specification remains CC-BY-4.0 (spec/LICENSE).

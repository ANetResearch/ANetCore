package peerwire

import "github.com/ANetResearch/ANetCore/coredet"

func coredetMarshal(v any) ([]byte, error) { return coredet.Marshal(v) }

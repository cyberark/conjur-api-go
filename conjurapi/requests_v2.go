package conjurapi

const v2APIHeader string = "application/x.secretsmgr.v2+json"

// v2APIHeaderBeta is the beta V2 header. Only a safe secret's value GET
// (/safes/{type}/{name}/secrets/{secret}/value) sends it: SaaS refuses the
// stable header there with HTTP 400 CONJ00195W.
const v2APIHeaderBeta string = "application/x.secretsmgr.v2beta+json"
const v2APIOutgoingHeaderID string = "Accept"
const v2APIIncomingHeaderID string = "Content-Type"

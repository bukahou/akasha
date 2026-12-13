package consent

// NewMemStore 给外部测试包 (consent_test) 用的内存存储: 契约测试在 consenttest 包里,
// 它引用 consent, 所以只能从 consent_test 调。
func NewMemStore() Store { return &memStore{} }

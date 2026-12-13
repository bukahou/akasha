package op

// NewMemGrantStore 给外部测试包 (op_test) 用的内存存储: 契约测试在 optest 包里,
// 它引用 op, 所以只能从 op_test 调。
var NewMemGrantStore = newMemGrantStore

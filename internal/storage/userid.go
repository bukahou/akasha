package storage

import (
	"errors"
	"strconv"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// # 用户编号在边界上的转换
//
// 库把用户编号当不透明的字符串 (account.UserID); 本服务的表里它是 users.id (BIGINT), 各表的
// user_id 列也是。本包交给库的编号一律是 users.id 的十进制写法 (userIDOf), 收回来时只认这一种
// 写法 (rowUserID): 正整数、没有前导零与正负号、不超出 int64。
//
// 库传来别的写法 (正常情况下不会有: 编号都是本包给出去的), 说明调用方出了错, 不猜、不截断,
// 也不拼进语句 (只以整数参数进入查询):
//   - 只读的查询按"查不到"处理 (GetUserByID 返回 nil, 查同意记录返回空);
//   - 要按它写入或修改数据的返回 errInvalidUserID, 什么都不写。

// errInvalidUserID 用户编号不是本服务给出的格式。
var errInvalidUserID = errors.New("用户编号不是本服务给出的格式 (正的十进制整数)")

// userIDOf 表内主键 → 交给库的用户编号。
func userIDOf(id int64) account.UserID {
	return account.UserID(strconv.FormatInt(id, 10))
}

// rowUserID 库的用户编号 → 表内主键。不是 userIDOf 能给出的写法时 ok 为 false。
func rowUserID(id account.UserID) (n int64, ok bool) {
	n, err := strconv.ParseInt(string(id), 10, 64)
	if err != nil || n <= 0 || userIDOf(n) != id {
		return 0, false
	}
	return n, true
}

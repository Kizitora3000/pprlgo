package pprl

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v4/ckks"
	"github.com/tuneinsight/lattigo/v4/ckks/bootstrapping"
	"github.com/tuneinsight/lattigo/v4/rlwe"
)

// 更新には1レベル使い，さらにブートストラップのスケール調整用に1レベル残す
const minUpdateLevel = 2

// PackedLayout は Nv x Na のQテーブルを，複数行ずつ暗号文に詰めるときの配置
type PackedLayout struct {
	Nv, Na    int
	RowsPerCt int
	NumCts    int
}

func NewPackedLayout(params ckks.Parameters, Nv, Na int) (PackedLayout, error) {
	rows := params.Slots() / Na
	if rows == 0 {
		return PackedLayout{}, fmt.Errorf("Na=%d does not fit in %d slots", Na, params.Slots())
	}
	return PackedLayout{Nv: Nv, Na: Na, RowsPerCt: rows, NumCts: (Nv + rows - 1) / rows}, nil
}

// Position は (状態, 行動) が入っている暗号文番号とスロット番号を返す
func (l PackedLayout) Position(s, a int) (ct, slot int) {
	return s / l.RowsPerCt, (s%l.RowsPerCt)*l.Na + a
}

// BootstrapClient は鍵を持つユーザー側
type BootstrapClient struct {
	params    ckks.Parameters
	layout    PackedLayout
	encoder   ckks.Encoder
	encryptor rlwe.Encryptor
	decryptor rlwe.Decryptor
	// 暗号化するのは (Q - qOffset) / qNorm．ブートストラップの誤差は値の3乗に比例して
	// 毎回同じ向きに溜まるので，qOffset をQ値の初期値にして大半の要素を0にする．
	qOffset float64
	qNorm   float64
}

func NewBootstrapClient(params ckks.Parameters, layout PackedLayout, sk *rlwe.SecretKey, pk *rlwe.PublicKey, qOffset, qNorm float64) *BootstrapClient {
	return &BootstrapClient{
		params:    params,
		layout:    layout,
		encoder:   ckks.NewEncoder(params),
		encryptor: ckks.NewEncryptor(params, pk),
		decryptor: ckks.NewDecryptor(params, sk),
		qOffset:   qOffset,
		qNorm:     qNorm,
	}
}

func (c *BootstrapClient) encrypt(values []float64, level int, scale rlwe.Scale) *rlwe.Ciphertext {
	pt := ckks.NewPlaintext(c.params, level)
	pt.Scale = scale
	c.encoder.Encode(values, pt, c.params.LogSlots())
	return c.encryptor.EncryptNew(pt)
}

func (c *BootstrapClient) constant(v float64) []float64 {
	values := make([]float64, c.params.Slots())
	for i := range values {
		values[i] = v
	}
	return values
}

// EncryptInitialQtable は全要素が initQ のQテーブルを暗号化する
func (c *BootstrapClient) EncryptInitialQtable(initQ float64, level int) []*rlwe.Ciphertext {
	cts := make([]*rlwe.Ciphertext, c.layout.NumCts)
	for i := range cts {
		cts[i] = c.encrypt(c.constant((initQ-c.qOffset)/c.qNorm), level, c.params.DefaultScale())
	}
	return cts
}

// UpdateRequest はユーザーがクラウドに送る暗号化済みの更新内容
type UpdateRequest struct {
	V    []*rlwe.Ciphertext // 状態のone-hot (Qテーブルの暗号文ごと)
	W    *rlwe.Ciphertext   // 行動のone-hotを全行に繰り返したもの
	Qnew *rlwe.Ciphertext
}

// EncryptUpdate は (s, a) を qNew に書き換える要求を作る．
// level と scale はクラウドのQテーブルの現在値 (公開情報)．
// 更新後のスケールがQテーブルと厳密に一致するように v, w のスケールを選ぶ．
func (c *BootstrapClient) EncryptUpdate(s, a int, qNew float64, level int, scale rlwe.Scale) UpdateRequest {
	target, _ := c.layout.Position(s, a)
	_, rowStart := c.layout.Position(s, 0)

	q := c.params.Q()
	scaleV := c.params.DefaultScale()
	scaleW := rlwe.NewScale(q[level]).Mul(rlwe.NewScale(q[level+1])).Div(scaleV)

	req := UpdateRequest{V: make([]*rlwe.Ciphertext, c.layout.NumCts)}
	for i := range req.V {
		v := make([]float64, c.params.Slots())
		if i == target {
			for j := 0; j < c.layout.Na; j++ {
				v[rowStart+j] = 1
			}
		}
		req.V[i] = c.encrypt(v, level+1, scaleV)
	}

	w := make([]float64, c.params.Slots())
	for r := 0; r < c.layout.RowsPerCt; r++ {
		w[r*c.layout.Na+a] = 1
	}
	req.W = c.encrypt(w, level+1, scaleW)
	req.Qnew = c.encrypt(c.constant((qNew-c.qOffset)/c.qNorm), level, scale)
	return req
}

// DecryptQtable はQテーブル全体を復号する (結果の取り出し・検証用)
func (c *BootstrapClient) DecryptQtable(cts []*rlwe.Ciphertext) [][]float64 {
	decoded := make([][]complex128, len(cts))
	for i, ct := range cts {
		decoded[i] = c.encoder.Decode(c.decryptor.DecryptNew(ct), c.params.LogSlots())
	}
	table := make([][]float64, c.layout.Nv)
	for s := range table {
		table[s] = make([]float64, c.layout.Na)
		for a := range table[s] {
			ct, slot := c.layout.Position(s, a)
			table[s][a] = real(decoded[ct][slot])*c.qNorm + c.qOffset
		}
	}
	return table
}

// BootstrapCloud はクラウド側．評価鍵だけを使い，秘密鍵 (Decryptor) は持たない．
type BootstrapCloud struct {
	params   ckks.Parameters
	btp      *bootstrapping.Bootstrapper
	Qtable   []*rlwe.Ciphertext
	NumBoots int // Bootstrapを実行した暗号文の延べ数
}

func NewBootstrapCloud(params ckks.Parameters, btp *bootstrapping.Bootstrapper, qtable []*rlwe.Ciphertext) *BootstrapCloud {
	return &BootstrapCloud{params: params, btp: btp, Qtable: qtable}
}

// Refresh はレベルが足りないときだけQテーブルをブートストラップし，実行したかを返す
func (c *BootstrapCloud) Refresh() bool {
	if c.Qtable[0].Level() >= minUpdateLevel {
		return false
	}
	for i := range c.Qtable {
		c.Qtable[i] = c.btp.Bootstrap(c.Qtable[i])
		c.NumBoots++
	}
	return true
}

// Update は Q += (v*w) * (Qnew - Q) を暗号文のまま計算する
func (c *BootstrapCloud) Update(req UpdateRequest) error {
	for i, q := range c.Qtable {
		if q.Level() < minUpdateLevel {
			return fmt.Errorf("Q-table ciphertext %d is at level %d: call Refresh first", i, q.Level())
		}
		mask := c.btp.MulRelinNew(req.V[i], req.W)
		if err := c.btp.Rescale(mask, c.params.DefaultScale(), mask); err != nil {
			return err
		}
		diff := c.btp.SubNew(req.Qnew, q)
		delta := c.btp.MulRelinNew(mask, diff)
		if err := c.btp.Rescale(delta, c.params.DefaultScale(), delta); err != nil {
			return err
		}
		c.Qtable[i] = c.btp.AddNew(q, delta)
	}
	return nil
}

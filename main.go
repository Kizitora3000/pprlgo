// 糖尿病データでのQ学習を，Qテーブルを暗号化したまま行う．
//
//	go run .               ブートストラップ版 (LogN=16: 128ビット安全，メモリ約12GB，全件で約6時間)
//	go run . -steps 200    先頭200件だけ
//	go run . -short        ブートストラップ版を軽い設定で動かす (LogN=13: 安全ではない．動作確認用)
//	go run . -mode legacy  従来版 (途中で秘密鍵を使って復号・再暗号化する)
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"pprlgo/doublenc"
	"pprlgo/party"
	"pprlgo/pprl"
	"pprlgo/qlearn"
	"strconv"
	"time"

	"github.com/tuneinsight/lattigo/v4/ckks"
	"github.com/tuneinsight/lattigo/v4/ckks/bootstrapping"
	"github.com/tuneinsight/lattigo/v4/rlwe"
)

const (
	numStates = 502 // UCIのデータセットの血糖値は最大で501

	// ブートストラップの正弦近似は x に対して約 (2π/256)^2/6 * x^3 の誤差を生む．
	// |x| が0.06程度以下になるように割って，この誤差を十分小さくする．
	qNorm = 16384
)

type options struct {
	short  bool
	report int
	tol    float64
	out    string
}

func main() {
	mode := flag.String("mode", "bootstrap", "bootstrap or legacy")
	dataDir := flag.String("data", "./preprocessed_diabetes_SRL_dataset", "directory of preprocessed CSV files")
	steps := flag.Int("steps", 0, "number of Q-table updates (0: all rows)")
	out := flag.String("out", "", "output JSON file (default: pprl_data_bootstrap.json or pprl_data.json)")
	short := flag.Bool("short", false, "bootstrap mode: use LogN=13 (INSECURE, for functional checks only)")
	report := flag.Int("report", 40, "bootstrap mode: print the error every this many steps (0: only at the end)")
	tol := flag.Float64("tol", 0.1, "bootstrap mode: maximum allowed absolute error of a Q value")
	flag.Parse()

	Agt := qlearn.NewAgent()
	Agt.LenQ = numStates

	opts := options{short: *short, report: *report, tol: *tol, out: *out}
	var run func(*qlearn.Agent, []transition, options) error
	var defaultOut string
	switch *mode {
	case "bootstrap":
		run, defaultOut = runBootstrap, "pprl_data_bootstrap.json"
	case "legacy":
		run, defaultOut = runLegacy, "pprl_data.json"
	default:
		check(fmt.Errorf("unknown mode %q: use bootstrap or legacy", *mode))
	}
	if opts.out == "" {
		opts.out = defaultOut
	}

	data, err := loadData(*dataDir, Agt.LenQ, Agt.Nact)
	check(err)
	fmt.Printf("loaded %d transitions from %s\n", len(data), *dataDir)
	if *steps < 0 {
		check(fmt.Errorf("-steps must not be negative"))
	}
	if *steps > 0 && *steps < len(data) {
		data = data[:*steps]
	}
	if len(data) == 0 {
		check(fmt.Errorf("no updates to run"))
	}
	check(run(Agt, data, opts))

	/*

		Nstep := 50000

		numInstances := 4
		CorridorEnvs := make([]*qlearn.Environment, numInstances)
		Agents := make([]*qlearn.Agent, numInstances)
		obs := make([][]int, numInstances)

		for i := 0; i < numInstances; i++ {
			CorridorEnvs[i] = qlearn.NewEnvironment()
			Agents[i] = qlearn.NewAgent()
			obs[i] = CorridorEnvs[i].Reset()
			Agents[i].Reset()
		}

		// クラウドのQ値は最初のエージェントで初期化(全エージェント共通)
		var encryptedQtable []*rlwe.Ciphertext
		for i := 0; i < Agents[0].LenQ; i++ {
			ciphertext := doublenc.FHEenc(params, encoder, encryptor, Agents[0].Q[i])
			encryptedQtable = append(encryptedQtable, ciphertext)
		}

		// ---
		all_trial := 0.0
		num_success := 0.0

		file, err := os.Create("result.txt")
		if err != nil {
			fmt.Println("Error:", err)
			return
		}
		defer file.Close()
		// ---

		for i := 0; i < Nstep; i++ {
			start := time.Now()
			fmt.Printf("───── %d ─────\n", i)

			println("Q candidates:")

			for j := 0; j < 1; j++ {
				act := Agents[j].SelectAction(obs[j], keyTools, encryptedQtable)

				rwd, done, next_obs := CorridorEnvs[j].Step(act)

				println("true Qnew:")

				Agents[j].Learn(obs[j], act, rwd, done, next_obs, keyTools, encryptedQtable)

				println("Q table:")
				printEncryptedQtableForDebug(params, encoder, decryptor, encryptedQtable)

				obs[j] = next_obs

				if done {
					if rwd == 5 {
						num_success++
					}
					all_trial++
					//fmt.Printf("%f, %f, %f\n", num_success, all_trial, num_success/all_trial)
					_, err = fmt.Fprintf(file, "%f,%f\n", all_trial, num_success/all_trial)

					if err != nil {
						fmt.Println("Error:", err)
						return
					}
				}
			}

			elapsed := time.Since(start)
			fmt.Printf("The operation of %d took: %f[sec]\n", i, elapsed.Seconds())
		}

		for i := 0; i < 4; i++ {
			for key, _ := range Agents[i].QKey {
				fmt.Printf("%s: %f\n", key, Agents[i].Q[Agents[i].QKey[key]])
			}
		}
	*/
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// transition はデータセットの1行
type transition struct {
	file       string
	s, a, next int
	reward     float64
}

// parseIndex は "119" と "119.0" の両方を読む
func parseIndex(text string, limit int) (int, error) {
	f, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return 0, err
	}
	if f != math.Trunc(f) || f < 0 || f >= float64(limit) {
		return 0, fmt.Errorf("index %q is not an integer in [0, %d)", text, limit)
	}
	return int(f), nil
}

// loadData は全CSV (列: 番号,s1,a1,r1,s2) を読む．
// ヘッダ行と，各ファイルの最終行 (次状態が無いことがある) は除く．
func loadData(dir string, lenQ, nact int) ([]transition, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.csv"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no CSV files in %s", dir)
	}
	var data []transition
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		records, err := csv.NewReader(file).ReadAll()
		file.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for i := 1; i < len(records)-1; i++ {
			t := transition{file: filepath.Base(path)}
			var errs [4]error
			t.s, errs[0] = parseIndex(records[i][1], lenQ)
			t.a, errs[1] = parseIndex(records[i][2], nact)
			t.reward, errs[2] = strconv.ParseFloat(records[i][3], 64)
			t.next, errs[3] = parseIndex(records[i][4], lenQ)
			for _, err := range errs {
				if err != nil {
					return nil, fmt.Errorf("%s line %d: %w", path, i+1, err)
				}
			}
			data = append(data, t)
		}
	}
	return data, nil
}

func saveQtable(path string, Qtable [][]float64) error {
	jsonData, err := json.Marshal(Qtable)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, jsonData, 0644); err != nil {
		return err
	}
	fmt.Printf("saved Q-table to %s\n", path)
	return nil
}

// compareQtable は平文のQ値との最大・平均絶対誤差を返す．NaNは最大誤差を+Infとして扱う．
func compareQtable(Agt *qlearn.Agent, got [][]float64) (maxErr, meanErr float64) {
	for s := range got {
		plain := Agt.GetQ(s) // 未訪問の状態は nil (全要素が初期値)
		for a := range got[s] {
			want := Agt.InitValQ
			if plain != nil {
				want = plain[a]
			}
			e := math.Abs(want - got[s][a])
			if math.IsNaN(e) {
				e = math.Inf(1)
			}
			maxErr = math.Max(maxErr, e)
			meanErr += e / float64(len(got)*len(got[s]))
		}
	}
	return maxErr, meanErr
}

// runBootstrap はブートストラップ版．クラウド側は秘密鍵を使わない．
func runBootstrap(Agt *qlearn.Agent, data []transition, opts options) error {
	set := bootstrapping.N16QP1546H192H32
	literal := set.SchemeParams
	if opts.short {
		literal.LogN, literal.LogSlots = 13, 12
		fmt.Println("WARNING: -short uses insecure parameters")
	}
	params, err := ckks.NewParametersFromLiteral(literal)
	if err != nil {
		return err
	}
	layout, err := pprl.NewPackedLayout(params, Agt.LenQ, Agt.Nact)
	if err != nil {
		return err
	}
	fmt.Printf("mode=bootstrap LogN=%d slots=%d logQP=%d Q-table ciphertexts=%d\n", params.LogN(), params.Slots(), params.LogQP(), layout.NumCts)

	start := time.Now()
	sk, pk := ckks.NewKeyGenerator(params).GenKeyPair()
	evk := bootstrapping.GenEvaluationKeys(set.BootstrappingParams, params, sk)
	btp, err := bootstrapping.NewBootstrapper(params, set.BootstrappingParams, evk)
	if err != nil {
		return err
	}
	fmt.Printf("setup: %s\n", time.Since(start).Round(time.Millisecond))

	// ブートストラップ後に残るレベル = SlotsToCoeffs を終えたレベル
	stc := set.BootstrappingParams.SlotsToCoeffsParameters
	topLevel := stc.LevelStart - len(stc.ScalingFactor)

	client := pprl.NewBootstrapClient(params, layout, sk, pk, Agt.InitValQ, qNorm)
	cloud := pprl.NewBootstrapCloud(params, btp, client.EncryptInitialQtable(Agt.InitValQ, topLevel))

	var encTime, updTime, bootTime time.Duration
	for i, tr := range data {
		Qnew := Agt.UpdateQ(tr.s, tr.a, tr.reward, tr.next)

		t := time.Now()
		booted := cloud.Refresh()
		dBoot := time.Since(t)

		t = time.Now()
		req := client.EncryptUpdate(tr.s, tr.a, Qnew, cloud.Qtable[0].Level(), cloud.Qtable[0].Scale)
		dEnc := time.Since(t)

		t = time.Now()
		if err := cloud.Update(req); err != nil {
			return err
		}
		dUpd := time.Since(t)

		encTime += dEnc
		updTime += dUpd
		fmt.Printf("file: %s\tindex:%d\tlevel:%d\tencrypt:%s\tupdate:%s", tr.file, i, cloud.Qtable[0].Level(), dEnc.Round(time.Millisecond), dUpd.Round(time.Millisecond))
		if booted {
			bootTime += dBoot
			fmt.Printf("\tbootstrap:%s", dBoot.Round(time.Millisecond))
		}
		fmt.Println()

		if opts.report > 0 && (i+1)%opts.report == 0 {
			maxErr, meanErr := compareQtable(Agt, client.DecryptQtable(cloud.Qtable))
			fmt.Printf("  after %d updates, %d bootstrapped ciphertexts: error max=%.3e mean=%.3e\n", i+1, cloud.NumBoots, maxErr, meanErr)
		}
	}

	Qtable := client.DecryptQtable(cloud.Qtable)
	maxErr, meanErr := compareQtable(Agt, Qtable)
	n := time.Duration(len(data))
	fmt.Printf("\nerror: max=%.3e mean=%.3e (tolerance %g)\n", maxErr, meanErr, opts.tol)
	fmt.Printf("per step: encrypt=%s update=%s bootstrap(amortized)=%s\n", (encTime / n).Round(time.Millisecond), (updTime / n).Round(time.Millisecond), (bootTime / n).Round(time.Millisecond))
	fmt.Printf("bootstrapped ciphertexts: %d\n", cloud.NumBoots)
	if err := saveQtable(opts.out, Qtable); err != nil {
		return err
	}
	if maxErr > opts.tol {
		return fmt.Errorf("maximum error %g exceeds the tolerance %g", maxErr, opts.tol)
	}
	return nil
}

// runLegacy は従来版．更新の途中で復号・再暗号化してノイズをリセットする．
func runLegacy(Agt *qlearn.Agent, data []transition, opts options) error {
	fmt.Println("mode=legacy")
	params, err := ckks.NewParametersFromLiteral(
		ckks.ParametersLiteral{
			LogN:         7,
			LogQ:         []int{35, 60, 60},
			LogP:         []int{45, 45},
			LogSlots:     6,
			DefaultScale: 1 << 30,
		})
	/* security level 128
	params, err := ckks.NewParametersFromLiteral(
		ckks.ParametersLiteral{
	LogN:         13,                // 13
	LogQ:         []int{35, 60, 60}, // []int{55, 40, 40},
	LogP:         []int{45, 45},
	LogSlots:     1,
	DefaultScale: 1 << 30,
	})
	*/
	if err != nil {
		return err
	}

	kgen := ckks.NewKeyGenerator(params)
	sk := kgen.GenSecretKey()
	encryptor := ckks.NewEncryptor(params, sk)
	decryptor := ckks.NewDecryptor(params, sk)
	encoder := ckks.NewEncoder(params)
	rlk := kgen.GenRelinearizationKey(sk, 1)
	evaluator := ckks.NewEvaluator(params, rlwe.EvaluationKey{Rlk: rlk})
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	keyTools := party.KeyTools{
		Params:     params,
		Encryptor:  encryptor,
		Decryptor:  decryptor,
		Encoder:    encoder,
		Evaluator:  evaluator,
		PrivateKey: privateKey,
		PublicKey:  &privateKey.PublicKey,
	}

	// クラウドのQ値を初期化
	encryptedQtable := make([]*rlwe.Ciphertext, Agt.LenQ)
	for i := range encryptedQtable {
		plaintext := make([]float64, Agt.Nact)
		for j := range plaintext {
			plaintext[j] = Agt.InitValQ
		}
		encryptedQtable[i] = doublenc.FHEenc(params, encoder, encryptor, plaintext)
	}

	var totalDuration time.Duration
	for i, tr := range data {
		startTime := time.Now()
		Agt.Learn(tr.s, tr.a, tr.reward, tr.next, keyTools, encryptedQtable)
		duration := time.Since(startTime)
		totalDuration += duration
		fmt.Printf("file: %s\tindex:%d\ttime:%s\n", tr.file, i, duration)
	}

	Qtable := make([][]float64, Agt.LenQ)
	for i := range Qtable {
		plaintext := doublenc.FHEdec(params, encoder, decryptor, encryptedQtable[i])
		Qtable[i] = make([]float64, Agt.Nact)
		for j := range Qtable[i] {
			Qtable[i][j] = real(plaintext[j])
		}
	}
	maxErr, meanErr := compareQtable(Agt, Qtable)
	fmt.Printf("\nerror: max=%.3e mean=%.3e\n", maxErr, meanErr)
	fmt.Printf("per step: %s\n", (totalDuration / time.Duration(len(data))).Round(time.Millisecond))
	return saveQtable(opts.out, Qtable)
}

func printEncryptedQtableForDebug(params ckks.Parameters, encoder ckks.Encoder, decryptor rlwe.Decryptor, encryptedQtable []*rlwe.Ciphertext) {
	for i, row := range encryptedQtable {
		decryptedRow := doublenc.FHEdec(params, encoder, decryptor, row)
		fmt.Printf("Decrypted Qtable Row %d: ", i)
		for _, val := range decryptedRow {
			fmt.Printf("%f, ", real(val))
		}
		fmt.Println()
	}
}

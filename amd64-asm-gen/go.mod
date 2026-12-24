module amd64-asm-gen

go 1.25.1

require (
	github.com/PlakarKorp/aes-gcm-siv v0.0.0-00010101000000-000000000000
	github.com/mmcloughlin/avo v0.6.0
)

require (
	github.com/ericlagergren/polyval v0.0.0-20230805202542-18692a1b76f9 // indirect
	github.com/ericlagergren/subtle v0.0.0-20220507045147-890d697da010 // indirect
	golang.org/x/mod v0.29.0 // indirect
	golang.org/x/sync v0.17.0 // indirect
	golang.org/x/sys v0.37.0 // indirect
	golang.org/x/tools v0.38.0 // indirect
)

replace github.com/PlakarKorp/aes-gcm-siv => ./..

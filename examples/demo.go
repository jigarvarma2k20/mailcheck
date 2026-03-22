package main

import (
	"fmt"

	"github.com/jigarvarma2k20/mailcheck"
)

func main() {
	// Initialize with zero config - uses GitHub list + local fallback
	v := mailcheck.New(mailcheck.Config{})
	defer v.Stop()

	emails := []string{
		"user@gmail.com",        // Valid (Popular)
		"hacker@mailinator.com", // Invalid (Disposable)
		"test@soco7.com",        // Invalid (Disposable)
		"human@outlook.com",     // Valid (Popular)
	}

	fmt.Println("Quick Email Validation Check")
	fmt.Println("----------------------------")
	for _, email := range emails {
		if v.Validate(email) {
			fmt.Printf("VALID %s\n", email)
		} else {
			fmt.Printf("BLOCKED %s\n", email)
		}
	}
}

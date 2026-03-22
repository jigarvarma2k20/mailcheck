package mailcheck

var (
	// DefaultPopularDomains is a list of common email providers.
	DefaultPopularDomains = []string{
		"gmail.com",
		"googlemail.com",

		"yahoo.com",
		"yahoo.co.uk",
		"yahoo.co.in",
		"yahoo.co.jp",
		"yahoo.fr",
		"yahoo.de",
		"yahoo.it",
		"yahoo.es",

		"outlook.com",
		"hotmail.com",
		"live.com",
		"msn.com",

		"icloud.com",
		"me.com",
		"mac.com",

		"proton.me",
		"protonmail.com",

		"zoho.com",
		"zoho.eu",
		"zoho.in",

		"yandex.com",
		"yandex.ru",

		"mail.ru",
		"inbox.ru",
		"list.ru",
		"bk.ru",

		"mail.com",
		"gmx.com",
		"gmx.de",

		"aol.com",

		"fastmail.com",
		"fastmail.fm",

		"hushmail.com",

		"tutanota.com",
		"tuta.com",

		"qq.com",
		"163.com",
		"126.com",

		"naver.com",
		"daum.net",

		"rediffmail.com",
	}
	// DefaultBlockedTLDs contains TLDs often used for spam or disposable emails.
	DefaultBlockedTLDs = []string{
		"gq", "cf", "ml", "tk",
	}
)

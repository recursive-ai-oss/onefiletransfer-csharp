// Keys and certificates generated for the fuzz targets with `openssl req -x509 -newkey rsa:2048 -nodes -days 36500`.
// They are test material: they protect nothing and are public on purpose.
namespace OneFileTransfer.Fuzz;

internal static class TestKeys
{
    public const string LocalCertificate = """
        -----BEGIN CERTIFICATE-----
        MIIDFzCCAf+gAwIBAgIUEaBHX740gdLzEZQC8OOhV6aNMYswDQYJKoZIhvcNAQEL
        BQAwGjEYMBYGA1UEAwwPZnV6eiB0ZXN0IExvY2FsMCAXDTI2MTIyMjIwNTkwNVoY
        DzIxMjYxMTI4MjA1OTA1WjAaMRgwFgYDVQQDDA9mdXp6IHRlc3QgTG9jYWwwggEi
        MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDAWQ5Ep3LcLikyV9JdkAcaKHkN
        SWIy63/v60orrPTWnRO0Ie70SJC5SaWBi72k6Ox3O9bBkaQY5l8/kjC1WinHCOIp
        jnrkhaNkw3nUt8TOSPiB68lWXoOCQZAEK1WpO8fyFqMGuvl3l44sU7uHBx2Fol37
        D9bJ/Xb8yle7F9jxgmMs1ilV32Z/4tCvzzEcbs2HNTH9geER66OiBYCSjTtfx/cg
        i0V55AtLfyBTEsDIVgiSYTNpcvxAxbQ9TFtjZXUihUpc7SCvbXITqCisYGGIHF6C
        59N0aQvKDpEguPuG6tAbxuIzLkEKYChDYPemPiFvl86ID2vh/9g7QI3Ksx+bAgMB
        AAGjUzBRMB0GA1UdDgQWBBRqqR/1T09R55B1eVl4vqVBQXic6jAfBgNVHSMEGDAW
        gBRqqR/1T09R55B1eVl4vqVBQXic6jAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3
        DQEBCwUAA4IBAQC4w0oDKRQ82z9iO7ELeqRYi2XqyAljoxMd1/pTFGow+pymt26r
        sYcmmO9Z74bPLMo42FcWZ/8C05bYNpg/mWzKcUiUQiA/qKiWMXpO3QjJ/chMx0sW
        epNJeiBN+UTa/+4C4biON+FZTe5etrB3gjH9PrPzkMDuHFFv3t8eCSwX9z+/UOkR
        MoG9XGHjP/oLknCk6TR2tbGI75wGVCmenUAtveUEbinpnW5a0dX5wVKQS8AAag/G
        bMhskfMwCO/vjFJMY1sDZnar7ADkk0KApQFuiadgHUclBfxQzwiL9VB+mrw7JuA4
        SYOmjt+BbV8l5/MOHBKZy63U95ImdY8BmCDd
        -----END CERTIFICATE-----
        """;

    public const string LocalKey = """
        -----BEGIN PRIVATE KEY-----
        MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDAWQ5Ep3LcLiky
        V9JdkAcaKHkNSWIy63/v60orrPTWnRO0Ie70SJC5SaWBi72k6Ox3O9bBkaQY5l8/
        kjC1WinHCOIpjnrkhaNkw3nUt8TOSPiB68lWXoOCQZAEK1WpO8fyFqMGuvl3l44s
        U7uHBx2Fol37D9bJ/Xb8yle7F9jxgmMs1ilV32Z/4tCvzzEcbs2HNTH9geER66Oi
        BYCSjTtfx/cgi0V55AtLfyBTEsDIVgiSYTNpcvxAxbQ9TFtjZXUihUpc7SCvbXIT
        qCisYGGIHF6C59N0aQvKDpEguPuG6tAbxuIzLkEKYChDYPemPiFvl86ID2vh/9g7
        QI3Ksx+bAgMBAAECggEABlk27RPU+gJdoGQlY92y06T+3QerKA+fp+mJGMR5BiZ7
        d96w+65I7NKGpvsCbFGDO27lxjaVC0mdGmKSlHRrHFAYex/70u28HJbjWMlXbjtN
        zLjD839KS1uAeo+MqSzfz1zHG2BLZOgHhjFqovWcfqJg4hwPDiFBg/4qOx1opnMe
        2z0oe7tw67iUS8TvdOcBacsQc1DFoCv2TKcjf+POGI9Hx0zhEnaM6ZmVNM+uKU2d
        SoruLgHJUVSjHJimEiC56oHf/DOBiiGducYsUCLhDiSzKeQV+7eC6uEF2HCoaox/
        boZ/334K3J4QEf8M09DZTCrC5WetUp6Mu3bkOb37gQKBgQDpMWgvvUwDeEr8bCAH
        Kv5aaL9HBTLvgT8geec6YkWcCZQaVFoFBdhKAiFOauz5ZDiq/sHNlc6xA49h5jqg
        k450EBj0dIZbtW0HmaLqrtrbT9gqQ/DDgNm9tjLro6a9XQ/WrxSeB4GF1wG8VQLe
        NXG1nqnuK8Nq/tdAi9vmzvE2YQKBgQDTKPwjj26nB8tVUeHw5s/ZpGiOCyWpewZr
        MWJxGV7aM1bet5m4FLdDeFkl98qIrNcK1sWscSmSx6v9E5MgT+ExYvUzb2Wh5J/4
        JLGhCWenVOON5se8q/pkcGY8ZM4ZDEkrN0Hlidwz/3QVy+nQMpGWaZwy/zCWFZdJ
        mot9/aBfewKBgDE6P99MG97jpxjQjpZUyis1z6NjgpQy+auWcGzP0BgXoY9JXVOQ
        H0/IUVWnlu0y7g+TBkCrLl4J/VvSaW/6lmkD+PCqJK75htHC6jSWwxbnLSAHBa2P
        5ud4rhk2i/2PxscwYK7XsM0bTX9/hsJ4D9AidYcU8AUHVVOH8t0vtJYhAoGAf2AQ
        wK6r8+vatwvevD+vD72CKHUG8fY5R/4RQOIp+nvPoiekfYtZhUSamjGgJdQFIA+w
        TDYy+syhrdbaADrPP8hO2wkOiJrt+HTCBb8znJezcIzO3bvsHhxDP5kbTbbAiGYb
        xQflIiStdNx9nU5zzgTE6WpQd6hsi0TDcmvFCvMCgYAH+VsXU3FnS/aIJGt4sRdx
        gfK0nYmXY1dgAwNoKq/hNHBOHhhuicIS9QFkgFKBdt1KIkic/Dh6KYM+AEO+dY7U
        uPecZK0pbWB3pSqQJ2mmmzmwezO/S/XrWMuzm37rgj8vwWRW0Fc32Hw7voASc8JX
        StYKrVLluHhX+ClqjHky/g==
        -----END PRIVATE KEY-----
        """;

    public const string PartnerCertificate = """
        -----BEGIN CERTIFICATE-----
        MIIDGzCCAgOgAwIBAgIUcVIkgYl+pE6QATXeK2XGIqcle+swDQYJKoZIhvcNAQEL
        BQAwHDEaMBgGA1UEAwwRZnV6eiB0ZXN0IFBhcnRuZXIwIBcNMjYxMjIyMjA1OTA1
        WhgPMjEyNjExMjgyMDU5MDVaMBwxGjAYBgNVBAMMEWZ1enogdGVzdCBQYXJ0bmVy
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmQu/BG2snGmwjrmfariJ
        6Tz9xAESXehZqyObY8TZuNHVXb4RRDGD1OY5ipF/S97kCddxIam6ZDYzgUy8VRsH
        dZjFYLNJy0uaKQrQi2KWHqlQzTDeWmVQxJ/bZuthgZ3XezwXQi9minajKjZygWcc
        O/ZbZHbW8/3GCJf9jfUDSEyJvgeiTd2wlOw6OJekashOb6fjiPV6jeKkQBLrBA4C
        h3PW7R+i4bOalQ7B1wB+s2b8fMJxUf86h/3pLyjW66+BiDyzc5xoXzaO92ZCyOR1
        zMX3Eqd1ndAqUR8cSSLOQs33arUYRqr1ei/ViYqsmahWxz7IBmPLxvvfuOpMU1eI
        5QIDAQABo1MwUTAdBgNVHQ4EFgQUxAEjIBm1EsDizxjftuygCe+grLgwHwYDVR0j
        BBgwFoAUxAEjIBm1EsDizxjftuygCe+grLgwDwYDVR0TAQH/BAUwAwEB/zANBgkq
        hkiG9w0BAQsFAAOCAQEAZrI+helfsTyX0k1tPIXf6PfdlJZE9eDpniPml64QDJr3
        ew40RbW6HPE92SDvv+DdO00d1OyoJUlJNpWk+ywj2l0hxx4NQQPrJa/UxM7CY8kL
        hQvj/wq+Z5VwpWJ4r0p8sO/PsjdUsPGshdNl5fh0M4JxqSjOQmTIf/BSGnYul2S3
        KqYWTRKryE+HoT/BTcpO/vpJC4B0pBoaIkahBDUu4EoUsp5Ftr3rmS6rzWLCnajB
        KEV05cZ3EeHnk/zde+VhOJe1i/u8/HBjlQPddIR0lui7wTJ1Y3YwwKlDpMkRSXls
        iQGZycm6m7/hzbNrknjI54Ka23znoqu5+NodkmHl3g==
        -----END CERTIFICATE-----
        """;

    public const string PartnerKey = """
        -----BEGIN PRIVATE KEY-----
        MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCZC78EbaycabCO
        uZ9quInpPP3EARJd6FmrI5tjxNm40dVdvhFEMYPU5jmKkX9L3uQJ13EhqbpkNjOB
        TLxVGwd1mMVgs0nLS5opCtCLYpYeqVDNMN5aZVDEn9tm62GBndd7PBdCL2aKdqMq
        NnKBZxw79ltkdtbz/cYIl/2N9QNITIm+B6JN3bCU7Do4l6RqyE5vp+OI9XqN4qRA
        EusEDgKHc9btH6Lhs5qVDsHXAH6zZvx8wnFR/zqH/ekvKNbrr4GIPLNznGhfNo73
        ZkLI5HXMxfcSp3Wd0CpRHxxJIs5CzfdqtRhGqvV6L9WJiqyZqFbHPsgGY8vG+9+4
        6kxTV4jlAgMBAAECggEABaZw3WV9J2MhgQtqTsLUWJeHWNqfRndDBDXy0SqdzRx2
        D5lqQsW/M7dyLWL0u6TVb2WUSCVfe76ihSYDl/LBAj7rHohP86DtZpF/JH41w5kF
        oiWpN9YgtrmeHH0ZIvNkVqjfxPJCC1+Y44CSFqPrX21Xb2yRv/1A9+VAl6KRhfQ6
        zNIXGhThC8KzuyiOkdQfCeN5iDFjJhxr/9N0sA+8o8hJOEbJNhA9comEf2uD6jq1
        YRFf5jKls6oateTsubX/dJvvGTt0511/jHE77vmbaOBLdkFSVyPF8eCR3ON/FJcg
        zF7H8n9O0PANLJad0683KVWJEh+GhdRCbJBq51MpIQKBgQDLKboyV7DSYWRsKhrl
        TpGDy+wUtFqFjgF2I3yJs53bTCLbsOwIrBJnSTSJnglqDmPeE4zKeQINXC1f9WO5
        xv0g2BvaHQ419Y7bu2FQArH7xv0UaInFsBt5cSC0HcNt/Nw68Wu9MsIXcR8toR2w
        YDxpR2zBBfoxqDOjVr6gFNTjdQKBgQDA2UzdFVZiO89iXB6AU2zR8HE47+l7iIWX
        rknTy6iG7p03D/lAShvG0JdLAoatnZe2lcfGUUleO4wlIeVs2sRY5l24C1IjFuyk
        ewzlocuXcE+Ku88CdkpmGz6AI5xS/DpHWHpdHI8Okyg9L9CO/+k4MZu0nTVRZLDT
        Y4KLNO2RsQKBgQCtGwvU01UNnQB1DVdHZS+lzf6FEbtDquDh6ZC2v/3UGkZlTJWB
        OiSgLwb971N0M3iyg5Pl/T9bZNwgtDTZ2YxbDOiGa1VtcqLb5QggpXtD3aRMXFpv
        wANY8aR89BNNxzNbYdN8LSCl2rRHK83hN86hocMvoMkywG/nUAUy3y0Z9QKBgDb8
        PjwzH0Q3BXRoC5JPNxHM2pt/XDUKwfxzhz1KLiz6z/ypI0o/Vxgi1WBfwgKyklVO
        830KJD8n/1d/CKk23xDx7frRz4ONv79ODmlS7nepYCSQU//BtojSb8mdXa8Tl5JM
        Ged+gxOGxcxcW7zKHrcU/e5LfK5OZVSAZPJIDwyhAoGAVS5mRov9olZbhhagkFs+
        yOjc2fqwmeNfiw0wt0s7HtVpHGqmLaQYoMG2UBHKjIBAQPP7ttfBK2KgYPZtZWtO
        XvV1RFoxDqV1Nm1akQtrjFwWjTjO+jh9b5BOh4XmjaFeM3v1Zn5WV0FvTGkg9Ob3
        omYDU8c7DKpXKHOqucjR0OA=
        -----END PRIVATE KEY-----
        """;

    public const string StrangerCertificate = """
        -----BEGIN CERTIFICATE-----
        MIIDHTCCAgWgAwIBAgIUKLUS57HtxVeCKDvL3mNevBuqbLQwDQYJKoZIhvcNAQEL
        BQAwHTEbMBkGA1UEAwwSZnV6eiB0ZXN0IFN0cmFuZ2VyMCAXDTI2MTIyMjIwNTkw
        NVoYDzIxMjYxMTI4MjA1OTA1WjAdMRswGQYDVQQDDBJmdXp6IHRlc3QgU3RyYW5n
        ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDdfDqpuHbxUhFc3O6/
        Q9c0Ee7MewLPArIsGWIlafOTbdPsh74UpaEeyklylYNF+0riO+d8v26wR8GqvRYc
        KoJz9Q8THhgSXd0z+AYIqZLfN1d6CLefL/QKdnjIXOzPuK1mhc0CvyxYWZVoYfrQ
        sI4J8cIZ3J5/zDJkmZYGlAaSa3q1Ynr0wJXvGXvcrnJvq0zbEIyggLPGBL/2HeMx
        9Sc+0evuCBqS1Flbo2pB8YSlP8ejVA7LhGLHsjuDXUrMJvAeOiMuzuaui0kB4xQP
        T9xemRy9saJU7pfc3FzvM0cLhrT3Tefo549qzgAuR/12o7ifZr58ZaYrwgOgoB5u
        saUHAgMBAAGjUzBRMB0GA1UdDgQWBBSQbHbLdD4czIZqob3UQzHhQB6g5DAfBgNV
        HSMEGDAWgBSQbHbLdD4czIZqob3UQzHhQB6g5DAPBgNVHRMBAf8EBTADAQH/MA0G
        CSqGSIb3DQEBCwUAA4IBAQA0Binb1UnAiS6pxWDBMR1Y6fGCosC+5+iazH7vQGYx
        hVSXS1Ik1QEwmwtkyEK6D/y2JAjExKDLwwXpk93Uitwrpc0MQMOUQY2U61KpEDKB
        v/v1GrrM4WsvxaAnM9usNg39gSPTugqYGNGcCnXeoBKdD8l/hRdT5UKa78jUyATw
        3A3XnrLFjjD6EVoLbjsUTWBiFIgBPS7SxXr+HvX45/f/nHqz5ixdG1+Zu8VbqRRM
        KPwOuyFhRd4N9XZPMH3OZFiQF47R7SU4tcq5Hse4FtDKPJZwK3yYWnElOTWWonNl
        AGuYdjd+WgZSqrc+Uvz3WtwEqI3qyFfirgjSXx+7VI8d
        -----END CERTIFICATE-----
        """;

    public const string StrangerKey = """
        -----BEGIN PRIVATE KEY-----
        MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDdfDqpuHbxUhFc
        3O6/Q9c0Ee7MewLPArIsGWIlafOTbdPsh74UpaEeyklylYNF+0riO+d8v26wR8Gq
        vRYcKoJz9Q8THhgSXd0z+AYIqZLfN1d6CLefL/QKdnjIXOzPuK1mhc0CvyxYWZVo
        YfrQsI4J8cIZ3J5/zDJkmZYGlAaSa3q1Ynr0wJXvGXvcrnJvq0zbEIyggLPGBL/2
        HeMx9Sc+0evuCBqS1Flbo2pB8YSlP8ejVA7LhGLHsjuDXUrMJvAeOiMuzuaui0kB
        4xQPT9xemRy9saJU7pfc3FzvM0cLhrT3Tefo549qzgAuR/12o7ifZr58ZaYrwgOg
        oB5usaUHAgMBAAECggEABe28wkJjM1ntwLf+XZyjqj2KpZWWCH5tCU23FZFpM8jM
        jJuWQSKtMpcvf8qmNhZnUgal69HDxululoheNaTp4ZcQ/WbZbuI0ceYt4rldFSdR
        I6FIqXTNwwW2tkz4tEISGqBH7jJH9RmyHjLKjjwToieDB4nb5dX3LOpPxyaFxdiK
        clp/9JuZnHch/8BG6JECv5K4m8s3iThvbr0Gpure+FWe88j50srw58yUDMkFdtsQ
        ZfEjBKDCtx1m8XEW6edebFz+CM2pu1X8PP9EwTNc+EhS8gxKLEdvbs9qt/fJISlt
        07QSrSplIIwccHS+85z+75LbEs5h0o53z29sSlwN3QKBgQD/4XrZAauzjt5hErFV
        IVJTLZyVUthOVKaq5NyDUZzgpFFduTXK2Zm7pdE7dNoWCfMLofhtNYFam0Wii8pX
        pPIY2ag/cnKTA1h5OPHaNqC6rJBeflSMxIGbYpKUYVAClHCGPA59u5NB5rNQDygm
        Yd/nTRYB426Oq9/q8IGeQMDgkwKBgQDdlqWSJB0dD+8vrH6/xa49t4S4qkqa3r7X
        48OVYCzexwmrsp1dKJEO5EsuEz+n5MNDwDY0zD2Ul3RAFjClrpp/YGoCWIhaCogK
        IoBMAs7Wk9c5RrcEaE/XrQU9wIZFqiMVKpssSNnPNvyOO2AJv0Qr2BkLF4APT+lG
        RcBiVAKWPQKBgBgLCc4GOCoBDKg2Z29GWEP0jzgAts51acu5AXddXc5F4ldaJdHP
        rIBTTlu12SAlAy9eoscwNd1bpalmVTbzCsSG/yYnDNj/gXqyfRcx9txThqU6XZt0
        g3EkS/2hPzFe3UvfrMTnsSiKEuM86Vrh63YCakT3J9ZEFCAxRRynnPf9AoGAM+np
        XHWthHOJPAgToeY0Ti1CoOj0lZf96iJoXgSsPn0vHNS53Wt1oKGHo4HK9hC4VpUf
        nfsDql5ZU/Je71IazCDQdUA8oau593XhzO0TfF4inD6e/h9aJVNZ2P/T9VpI4dqb
        hCKFNPDS9peehmoTFJqKM3kL/YphQp9w1RiNipkCgYAOgds+zAzGqWtaUtJ/wWh3
        tsodvj+x+v6xye6s8IMpQ0/PilRHEl6fYk1vjrmrtWBxXxYKpU9siHwqIjshydlq
        aQq+aT992YMwXNO68NpfQSob6byVM/+1pOWcnz+brsLa7jd6gulq4C2FxvHlrsnw
        RN/bcwWqYxdnqrApMZDVkQ==
        -----END PRIVATE KEY-----
        """;

}

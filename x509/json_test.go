package x509

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509/pkix"
)

func TestCertificateJSON(t *testing.T) {
	tests := []struct {
		file     string
		expected string
	}{
		{
			file:     "dadrian.io.pem",
			expected: `{"version":3,"serial_number":"305886419700358386478020960166137792057035","signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"issuer":{"common_name":["Let's Encrypt Authority X3"],"country":["US"],"organization":["Let's Encrypt"]},"issuer_dn":"CN=Let's Encrypt Authority X3, O=Let's Encrypt, C=US","validity":{"start":"2017-04-13T19:32:00Z","end":"2017-07-12T19:32:00Z","length":7776000},"subject":{"common_name":["dadrian.io"]},"subject_dn":"CN=dadrian.io","subject_key_info":{"key_algorithm":{"name":"RSA","oid":"1.2.840.113549.1.1.1"},"rsa_public_key":{"exponent":65537,"modulus":"8qJlL2z5O7SyETMVLpWZsi/ROt/QAw5YoykU/LCUT1O+aeQssbjSPLMxkG7d1GD4wIRP9ssXNIeRzARKBFtjznn+pBmcMCgRL9vN28zZDnLhdbK0mAZZiO+cmt/b8iju+iacZdZCAO0B4BrmP/GoS7U/BrTD52ATR/uLqCjsEQz6Udu82OxHGZbhUzyzaX9qKfHb5MGY8MDwvXjUEo/3B9BY86iz6hZqRMwYJJn1cy2rb3FR1djUNEB6W/nUy9bX/FJhKSgd3lxAg2nYTAh4u2WYQ1zwJBrBVG5qsXwYfD/p7GxBenh5uSj2nefuNStu59u2VgSI15nVkclMaWcyZQ==","length":2048},"fingerprint_sha256":"76399969b581934c3a94e49aacda4e8b75f47f0ee78f4243f1cde7be71570f38"},"extensions":{"key_usage":{"digital_signature":true,"key_encipherment":true,"value":5},"basic_constraints":{"is_ca":false},"subject_alt_name":{"dns_names":["dadrian.io"]},"authority_key_id":"a84a6a63047dddbae6d139b7a64565eff3a8eca1","subject_key_id":"8437e8fbed4c19b3d49142e1f43f698297d72780","extended_key_usage":{"server_auth":true,"client_auth":true},"certificate_policies":[{"id":"2.23.140.1.2.1"},{"id":"1.3.6.1.4.1.44947.1.1.1","cps":["http://cps.letsencrypt.org"],"user_notice":[{"explicit_text":"This Certificate may only be relied upon by Relying Parties and only in accordance with the Certificate Policy found at https://letsencrypt.org/repository/"}]}],"authority_info_access":{"ocsp_urls":["http://ocsp.int-x3.letsencrypt.org/"],"issuer_urls":["http://cert.int-x3.letsencrypt.org/"]}},"signature":{"signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"value":"Mdm7dQzo4ptGTGwfXiMaUJbQOVsvWu/EBYDZfEruO1a9PHffp1/u/8KuEyn5/8HEN1mRJ0/4W3v98DK0kwEG8jZhG9EKvD1rwMwNEEpZxs/T3yJE16lCwHHqCo59wDaUHiLI2clSe5K6CuB6d7P+s0KoaYQ/zF7F3+1v1ULWoxy2ugZWLZW2NE6QHmmEOAt0b7RHaCedgXYbEgMReLnOEbKEW0XK0SWLB0ZirhuaJizWP2hWXrkMflRNRNHN1qjWGwz6N3xwTgCo77l4TJqIUHKmagLafAUzxFWmFG3Yiqpskl5xhCSiEEC4VgIfffxA+CwiB84Hf2LUUeYnWQcmAw==","valid":false,"self_signed":false},"fingerprint_md5":"2717af7f6459742355b9cdd60c6cd46d","fingerprint_sha1":"88f3bd5c2d8ca749aeb04823c19d9fea9d8b398d","fingerprint_sha256":"9f5c853220c6e2015390a38cd0cba8b3a5caac6344b9c9223ec3d2612a846d3d","tbs_noct_fingerprint":"3e95ebcea16c31f495123aed393deca706f0f796cd6187a5044c1a2161fe2e21","spki_subject_fingerprint":"8a5d4cbab48316c11c5b2fa053ad119f807bf41a29cc97f713edd3e46c3f53a2","tbs_fingerprint":"3e95ebcea16c31f495123aed393deca706f0f796cd6187a5044c1a2161fe2e21","validation_level":"DV","names":["dadrian.io"],"redacted":false}`,
		},
		{
			file:     "ian.test.cert",
			expected: `{"version":3,"serial_number":"13905679301969112323","signature_algorithm":{"name":"SHA1-RSA","oid":"1.2.840.113549.1.1.5"},"issuer":{"common_name":["IAN Test"],"country":["US"],"locality":["Champaign"],"province":["IL"],"organization":["UIUC"],"organizational_unit":["CS"],"email_address":["test@iantest.com"]},"issuer_dn":"emailAddress=test@iantest.com, CN=IAN Test, OU=CS, O=UIUC, L=Champaign, ST=IL, C=US","validity":{"start":"2016-09-07T21:10:12Z","end":"2017-09-07T21:10:12Z","length":31536000},"subject":{"common_name":["IAN Test"],"country":["US"],"locality":["Champaign"],"province":["IL"],"organization":["UIUC"],"organizational_unit":["CS"],"email_address":["test@iantest.com"]},"subject_dn":"emailAddress=test@iantest.com, CN=IAN Test, OU=CS, O=UIUC, L=Champaign, ST=IL, C=US","subject_key_info":{"key_algorithm":{"name":"RSA","oid":"1.2.840.113549.1.1.1"},"rsa_public_key":{"exponent":65537,"modulus":"5Sj63YALzwmLnXNWuFmAZlv6sWelKFbP+SWPPEtsjXGHE8R0rAE6lRjjCPw8CRMIIQgGeyxDuB0kLDiR6gG6aHOOb1hdOcxhS7Cw7YsICeZ7V6fN9+opFGwdKJ998TvWsl1Vw2crfTL0P9YmRivevk9kOVfmj/dFvqRzLL81CmNnDwfsgqo4l1/WxpOpB5+gua5Fu+q3WyEk8oPcr5jX5z4d8AVhi1ZUYBr8wNrlR/RWfTJYqL0uch6hg2dLlzodG7v6kKSH/GVhPd1+eL4Kp4kNaFiJkHstRDz9YZ0y505Z8VF9V3WRsZ7l6JyyRR7dbqJTwiVYM7uESKN2inDMYw==","length":2048},"fingerprint_sha256":"688d5164e9da2ebcbcc8dca96513f500687acc7a70aa025c7f268a75ebc23f71"},"extensions":{"key_usage":{"digital_signature":true,"key_encipherment":true,"value":5},"issuer_alt_name":{"dns_names":["example.1.com","example.2.com"],"email_addresses":["test@iantest.com","test2@iantest2.com"],"ip_addresses":["1.2.3.4"],"other_names":[{"id":"1.2.3.4","value":"DCBEQlZ6YjIxbElHOTBhR1Z5SUdsa1pXNTBhV1pwWlhJPQ=="}],"registered_ids":["1.2.3.4"],"uniform_resource_identifiers":["http://www.insecure.com"]}},"signature":{"signature_algorithm":{"name":"SHA1-RSA","oid":"1.2.840.113549.1.1.5"},"value":"NKUyMbXEPqjfHmhThDqPF5onrwqVAtumI0FQtfZs7V1Ve4fPU+Hc7jNvyGzv3h2qynKORbX+ZgXX1yUaVL3VJBpKogwr8ogpVbr5q/D5KrIwI8nUHF9meMPjDj0imtuE4KqSSvHa9YqT16e1iMwcs9vYEmpetIVs8pGIUp9DtpSKV9sn0ZlaLRO4lA1Cx25N8W5Ue3Qoj78Vl/lZCIBn4Whqpo/h5joOlETNyghzm8Cw0PAMviC/k/rFstizrWa1c8s60Ex5S3A4cdIvF03U5mwYSGMxgfi7TvD6uRlp/L7t6VSxHChq3C9j965Xec2qK6klS/4XXVAizN7/V/6TEA==","valid":true,"self_signed":true},"fingerprint_md5":"b930cccf8bf02db782dadb8e7171d783","fingerprint_sha1":"51e9e3ddf2d7d46bd269851efbcb574aa4ac47c1","fingerprint_sha256":"2b96e909ccec2ef95d0ef20678a05844c46308d44a78958b4fa9e474a522683b","tbs_noct_fingerprint":"7729889cecc4fd392a4b1bff3222093345e3cc0a7b8f35b1fb3b2a7201818093","spki_subject_fingerprint":"d417ddc01fb3d88a50ed9dca6fd7e1484e6043dc64fc743fbb17f57af10cc13b","tbs_fingerprint":"7729889cecc4fd392a4b1bff3222093345e3cc0a7b8f35b1fb3b2a7201818093","validation_level":"unknown","redacted":false}`,
		},
		{
			file:     "name.constraint.test.cert",
			expected: `{"version":3,"serial_number":"18008675309","signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"issuer":{"common_name":["Name constraint"],"country":["US"],"organization":["Mother Nature"],"organizational_unit":["Everything"]},"issuer_dn":", CN=Name constraint, OU=Everything, O=Mother Nature, C=US","validity":{"start":"2055-12-01T06:07:08Z","end":"2056-09-01T21:58:32Z","length":23817084},"subject":{"common_name":["gov.us"],"country":["US"],"locality":["Tallahassee"],"province":["FL"],"street_address":["3210 Holly Mill Run"],"organization":["Extreme Discord"],"organizational_unit":["Chaos"],"postal_code":["30062"]},"subject_dn":", CN=gov.us, postalCode=30062, street=3210 Holly Mill Run, ST=FL, L=Tallahassee, OU=Chaos, O=Extreme Discord, C=US","subject_key_info":{"key_algorithm":{"name":"RSA","oid":"1.2.840.113549.1.1.1"},"rsa_public_key":{"exponent":65537,"modulus":"n+JmzHjuCRUfD7xtSNdfRcWjSmr1g13nDYYn/2dfMBz4AxYdlQEiB0/7dcEU7oC1LX+j0RvZW8RzASv/0drgN2WWarUrUmqR1Ka8NzYLyfz0cSoZHnymzSUsTAIqIlrNgbTkOHfYo6wVmIZn1Nrj69ucF/I6oHYmeS/6QrSuPHKMw7rdMkBMs8ydMFAZmBORBxrA1btpxr7OyjYoxaICISzKV3vcC1kC4RRyDp7aqbDM3XaIdioUhLc4R3begfg1N1ouwHMCGyis4RKZSku9sFf537juNeFarBK3YJ7ElSxEpK5+kg7rDNjuUDfzSnk77Ege0K6+a0GHyyT5Ual1Bw==","length":2048},"fingerprint_sha256":"90fd46b51b555e29b770cd37100c738cbf6edb23b894a20e6090476406c21b6b"},"extensions":{"key_usage":{"digital_signature":true,"key_encipherment":true,"certificate_sign":true,"value":37},"basic_constraints":{"is_ca":true},"subject_alt_name":{"dns_names":["gov.us"]},"name_constraints":{"critical":false,"permitted_email_addresses":["email","LulMail"],"permitted_directory_names":[{"common_name":["uiuc.net"],"country":["US"],"locality":["Champaign"],"province":["IL"],"street_address":["601 Wright St"],"organization":["UIUC"],"organizational_unit":["ECE"],"postal_code":["61820"]}],"permitted_registred_id":["1.2.3.4"],"excluded_names":["banned.com"],"excluded_ip_addresses":[{"cidr":"192.168.1.1/16","begin":"192.168.0.0","end":"192.168.255.255","mask":"255.255.0.0"}]},"authority_key_id":"010203","extended_key_usage":{"server_auth":true,"client_auth":true},"certificate_policies":[{"id":"2.23.140.1.2.2"},{"id":"1.2.3.4.5"}],"authority_info_access":{"ocsp_urls":["http://theca.net/ocsp"],"issuer_urls":["http://theca.net/totallythecert.crt"]}},"signature":{"signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"value":"SxvJhcCgxbENfrLmAjWN6K7UFstegR1Q1w+kMBhXmP+mXhGQS/YQRdXuXoFSHgoVpoAj+WpMM4PT3oJBBr15M+bkddJQE8tBpBh1w4RJMRTPZg3jNvbtj0Hii0icLfcxVFl9C9tIFMd+AR/24fjbXHcmwr+S4CDn1x0FiruMxgHm0XJ7bKTdAkuGQmZNlifg8tW5MiKt4jFw2qL0l4w28oG85jGObeFap95BsrVwjpV9xAlPGTo2W40AX8n7gsDDlIQ6U199vIrV3AHIYp4us7jbDQxgKEh9rR2lmDhRgyTnMyNNwdN4IYIu4EO+M3HMgSXE/Uq7luYRawlstr0hRQ==","valid":false,"self_signed":false},"fingerprint_md5":"6eaaae82f776e452f1153fa8bb8eef71","fingerprint_sha1":"125ec8dbac641e8052c8124a2a5ecd395b786a17","fingerprint_sha256":"07dfb51c8ba3d84feddee9e627d28c1c93e9cc6df3fdd58211b1c66cf2977e7c","tbs_noct_fingerprint":"4198c18ce4a65233d3fe5d2e115a74ac96f4fe59b12cb7d31c64a3a8fb6792dd","spki_subject_fingerprint":"55d3553d159e050be0cf8a55c9229d8cdd48ad783aa578ad0eb5cebe1bc71131","tbs_fingerprint":"4198c18ce4a65233d3fe5d2e115a74ac96f4fe59b12cb7d31c64a3a8fb6792dd","validation_level":"OV","names":["gov.us"],"redacted":false}`,
		},
		{
			file:     "san.test.cert",
			expected: `{"version":3,"serial_number":"11969031822203118914","signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"issuer":{"common_name":["SAN Test"],"country":["US"],"locality":["Champaign"],"province":["IL"],"organization":["UIUC"],"organizational_unit":["CS"],"email_address":["test@santest.com"]},"issuer_dn":"emailAddress=test@santest.com, CN=SAN Test, OU=CS, O=UIUC, L=Champaign, ST=IL, C=US","validity":{"start":"2016-08-24T18:55:08Z","end":"2018-08-24T18:55:08Z","length":63072000},"subject":{"common_name":["SAN Test"],"country":["US"],"locality":["Champaign"],"province":["IL"],"organization":["UIUC"],"organizational_unit":["CS"],"email_address":["test@santest.com"]},"subject_dn":"emailAddress=test@santest.com, CN=SAN Test, OU=CS, O=UIUC, L=Champaign, ST=IL, C=US","subject_key_info":{"key_algorithm":{"name":"RSA","oid":"1.2.840.113549.1.1.1"},"rsa_public_key":{"exponent":65537,"modulus":"zNNJPiLkZhaNcLFfuffykzP4925ggaM+XcLoNkvvHivT4bqFKChmhTbE5J9ZGJgy2adniWEApjQHLRhRui6aO4CWkbP63iJTKJ1CyjV2tUO4ObgMsWlsOPD0ccqUdqw3QpqTgvelBIjENl+bB9yXSe+kDb64cQpi9SaT1STVr/CTrDpDD0THdf1GFqFlKM0ioY8u2pa293rn50o9TLtIr4l6kzQaRopzfZPnJ+CWXTjGIp4YypULsbvp8LIcPIRyp/6U7j8XMhJr33DW5wOfPcKBT/aJm5PILRwKHodQ14yNxKW0g+OizTHKdRkVHEKSwFEp4rEfsr20erx6Vyh7Fq+7IjoP/5gTbNJmWRxJ1h88xpCxETNfpqXt4x5LkTA9sXpMNTk4Bpy02k/0KNMqTO2osI5Mof5+hxGe7CkhaB1OujmaoPMRB7+cKCIf5dv1u+0GH4k7YlOwYiev+mHzIOd04rdJG0MN/y60tEgjs7JiC75AKMldRfqHZ+ZII0NV","length":3072},"fingerprint_sha256":"8aef7c362bb4dfc4a83f33dcdcb016b1473ed2a87cb815ddf332f6eb076bd133"},"extensions":{"basic_constraints":{"is_ca":true},"subject_alt_name":{"directory_names":[{"common_name":["My Name"],"country":["US"],"organization":["My Organization"],"organizational_unit":["My Unit"]}],"dns_names":["dns1.test.com","dns2.test.com"],"email_addresses":["email@testsan.com"],"ip_addresses":["1.2.3.4"],"other_names":[{"id":"1.2.3.4","value":"DBVzb21lIG90aGVyIGlkZW50aWZpZXI="}],"registered_ids":["1.2.3.4"],"uniform_resource_identifiers":["http://watchit.com/"]},"authority_key_id":"b970e26ca9347b9f94a434d931d0891cdc273f56","subject_key_id":"b970e26ca9347b9f94a434d931d0891cdc273f56"},"signature":{"signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"value":"FAHBXJgYGi3MSKfj8npv+C1LlBbUdSMvqBEm4VSYIrsWHQeAabn4xiEzEs9QX3JsJD/muSo5y7VOiDOOuICPgh8ZDVJ1Rp1IFpr3HZsvLxLaKC7p/6Qc9MOFrZR2zwLjTc4VgVJ2r1X596duXuE/we5RMfAPTrqT20CVuiblsF2vvOJLmQr9o17a0kqAVukkffUoGvHRe1FC4lO4BkJq1DiXzRSUwxXh9Mzb4aGkNzltgP3HSXPzXTAGq9YxDoV86S1ITzTHDlFQpZoCsXXG4FKhw64gKWO3mFAbM8YMp4cLzdci9TRbiJVO/ZZnNROlBfPQTLtxSri5Emj9sWCDLAW3TGfDRDCPsYZGcImhpNFtlUkt+RLhdMsQk95lcahZp9pyHd2NgjsaSsQdJ+/H3F6+7nUTiwHmF0+yUfp6I5uVoFwEM1LYPWQ+YFfDSaZqzYty9TxwIBy57w59l74+lcx4AilhpT9yam5UfknMXdfI+ZYLK+uuqqhvcEKP+hR6","valid":true,"self_signed":true},"fingerprint_md5":"ce2473da2a3c2f6f6abd24523acd70e3","fingerprint_sha1":"8cdead6be60527f06708cd2a3b771914dcc5e927","fingerprint_sha256":"97f710a8fbec337da46bdc700df02029e1bd68abd1ccf8a1e8c61cd0db99b5bf","tbs_noct_fingerprint":"1ce4125fdc6a8fb884ca8c83e7b0e26fcddf5703ff3c4819573b9c907f33fbc0","spki_subject_fingerprint":"603db6169df03726f8f3c390a8f2e48ad749da598ea8b16befaed05c7ff62d4e","tbs_fingerprint":"1ce4125fdc6a8fb884ca8c83e7b0e26fcddf5703ff3c4819573b9c907f33fbc0","validation_level":"unknown","names":["1.2.3.4","dns1.test.com","dns2.test.com","http://watchit.com/"],"redacted":false}`,
		},
		{
			file:     "dsa_pk.cert",
			expected: `{"version":3,"serial_number":"1208925819615860693084129","signature_algorithm":{"name":"SHA1-RSA","oid":"1.2.840.113549.1.1.5"},"issuer":{"common_name":["Audkenni Secure Server CA"],"country":["IS"],"organization":["Audkenni hf."],"organizational_unit":["Secure Server CA"]},"issuer_dn":"CN=Audkenni Secure Server CA, OU=Secure Server CA, O=Audkenni hf., C=IS","validity":{"start":"2009-01-09T16:26:17Z","end":"2010-01-26T12:54:17Z","length":32992080},"subject":{"common_name":["ip.Arnasonfaktor.is"],"country":["IS"],"locality":["Reykjavik"],"province":["Iceland"],"organization":["Arnason Faktor"],"organizational_unit":["ip.arnasonfaktor.is"]},"subject_dn":"CN=ip.Arnasonfaktor.is, OU=ip.arnasonfaktor.is, O=Arnason Faktor, L=Reykjavik, ST=Iceland, C=IS","subject_key_info":{"key_algorithm":{"name":"DSA","oid":"1.2.840.10040.4.1"},"dsa_public_key":{"g":"9+GghdabPd7LvKtcNrhXuXmUr7v6OuqC+VdMCz0HgmdRWVeOutRZT+ZxBxCBgLRJFnEj6EwoFhO3zwkyjMim4TwWeotUfI0o4KOuHiuzpnWRbqN/C/ohNWLx+2J6ASQ7zKTxvqhRkImog9/hWuWfBpKLZl6Ae1UlZAFMO/7PSSo=","p":"/X9TgR11EilS30qcLuzk5/YRt1I870QAwx4/gLZRJmlFXUAiUftZPY1Y+r/F9bow9subVWzXgTuAHTRv8mZgt2uZUKWkn5/oBHsQIsJPu6nX/rfGG/g7V+fGqKYVDwT7g/bTxR7DAjVUE1oWkTL2dfOuK2HXKu/yIgMZndFIAcc=","q":"l2BQjxUjC8yykrmCouuEC/BYHPU=","y":"bY8lujOuWu/IoIxz9mojYReO6rw9zsCkpblrVLuzlgui2JMI465K/1a+SzKHT/bo2K1/NbOe0UZry/jN6emSNNj/sgc5pdxYCh2c4amIeLkXDoUOOeztn19/dyLtRB7Npf7H+1Ip1LLUegSQPS6LAO80flb6ftNCRU85G7stvy8="},"fingerprint_sha256":"19ec4c6b3f515b8b2f82fa475a096c71c842c64c9ece251ef8452a6e1d8544f2"},"extensions":{"key_usage":{"digital_signature":true,"content_commitment":true,"key_encipherment":true,"data_encipherment":true,"value":15},"authority_key_id":"c21f54e3ac5dc886704ffeeeb2c7b13a44f3ea5d"},"unknown_extensions":[{"id":"2.16.840.1.113730.1.1","critical":false,"value":"AwIGQA=="}],"signature":{"signature_algorithm":{"name":"SHA1-RSA","oid":"1.2.840.113549.1.1.5"},"value":"BQc6It3YV3KDgAD6XVcRivzs/U5lYsa7tRw57jYQ3wD7HOEFqdyAi15+PledmPbGOfx0/WuF+X1pVFZCWjzQtdT20Qwe3woW3rYExkZHQMUMD9a1I3JZlRhzA5Lw6VD83C1YgJ/8MO0ka+innqRYrPDL4jLl5S1Rld8yuAUR4vo=","valid":false,"self_signed":false},"fingerprint_md5":"d7ba7aadc3b1c75cac88b4a66e5c9bde","fingerprint_sha1":"f29179add76028cf49737c46d84406ae891ec5e6","fingerprint_sha256":"d13e169153c233f1418568a64c7a5661b80064e38ee60de69fafc25a5b768782","tbs_noct_fingerprint":"e1cecad111fcb3a38c5ea2fe876d66b67aec51065f2a384003ee563209a0978c","spki_subject_fingerprint":"f984446b18e789d5349f49f1176ba148f92aee6034596fb230ae5211fb83466a","tbs_fingerprint":"e1cecad111fcb3a38c5ea2fe876d66b67aec51065f2a384003ee563209a0978c","validation_level":"unknown","names":["ip.Arnasonfaktor.is"],"redacted":false}`,
		},
		{
			file:     "ecdsa_pk.cert",
			expected: `{"version":3,"serial_number":"3371304046587445890","signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"issuer":{"common_name":["Google Internet Authority G3"],"country":["US"],"organization":["Google Trust Services"]},"issuer_dn":"CN=Google Internet Authority G3, O=Google Trust Services, C=US","validity":{"start":"2018-06-26T06:53:01Z","end":"2018-09-04T06:42:00Z","length":6047339},"subject":{"common_name":["mail.google.com"],"country":["US"],"locality":["Mountain View"],"province":["California"],"organization":["Google LLC"]},"subject_dn":"CN=mail.google.com, O=Google LLC, L=Mountain View, ST=California, C=US","subject_key_info":{"key_algorithm":{"name":"ECDSA","oid":"1.2.840.10045.2.1"},"ecdsa_public_key":{"b":"WsY12Ko6k+ez671VdpiGvGUdBrDMU7D2O848PifSYEs=","curve":"P-256","curve_oid":"1.2.840.10045.3.1.7","gx":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY=","gy":"T+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=","length":256,"n":"/////wAAAAD//////////7zm+q2nF56E87nKwvxjJVE=","p":"/////wAAAAEAAAAAAAAAAAAAAAD///////////////8=","pub":"BLEW+n5URDCiNs4UhzvfOUkHJgwkWJVbP/Hyd6OmIUu1qoiU9IcsJZH4c8+FdIVMb7K1gwphx0Sy0mhsoEYL9EU=","x":"sRb6flREMKI2zhSHO985SQcmDCRYlVs/8fJ3o6YhS7U=","y":"qoiU9IcsJZH4c8+FdIVMb7K1gwphx0Sy0mhsoEYL9EU="},"fingerprint_sha256":"3d82c0e8c96edec5a3259e063fba0111f7916d7e0755f5e882c62e6d049a1b27"},"extensions":{"key_usage":{"digital_signature":true,"value":1},"basic_constraints":{"is_ca":false},"subject_alt_name":{"dns_names":["mail.google.com","inbox.google.com"]},"crl_distribution_points":["http://crl.pki.goog/GTSGIAG3.crl"],"authority_key_id":"77c2b8509a677676b12dc286d083a07ea67eba4b","subject_key_id":"0bc4a33fec3fa89a58d01ba2530f4774f0644dd8","extended_key_usage":{"server_auth":true},"certificate_policies":[{"id":"1.3.6.1.4.1.11129.2.5.3"},{"id":"2.23.140.1.2.2"}],"authority_info_access":{"ocsp_urls":["http://ocsp.pki.goog/GTSGIAG3"],"issuer_urls":["http://pki.goog/gsr2/GTSGIAG3.crt"]}},"signature":{"signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"value":"HkrBrbCHCCsur3e5qxJVHJWasboIApWUFrI8BgOq1mXr0XVz3vlOVat9CfnWQO8n/3pR9y7t0awM6uryH1jTZEdOxVfX2yCKOfjNcgWw6G09k5od5C0RyeXIoC1FZMEXd8hRSSQxuG4NljPWwAIjAMJPX9CgU1GUi0NSIT2hm1p4u8bMHizhvHqZm+aU6PtB5JUk/jJFxESLHhvUJpmWFcLM1mAlPlIvP9iZlZRlRNtkvc8PnFQoZZiJe0geTI5vNkUYvWX8QsU5NT9xWhgAxqr0Pbmbo8UmqrEltc+7ZpoUKQqHOsk7mXGuF29uJl7G9TImIq/MeLqt/p2SUCVSDg==","valid":false,"self_signed":false},"fingerprint_md5":"ed7f87bad268e667a604330850fdcca4","fingerprint_sha1":"c811986655648b871ee9b91c0b6768f362de7d69","fingerprint_sha256":"c1bd898b62dbb24b421ed0a329e47e1bc493c8185c4f34b9450514034e9ad363","tbs_noct_fingerprint":"819c0ae03795230ea4eada083ce6f371508e48b9f370fc499b0ebb01913a40b9","spki_subject_fingerprint":"e8223dca6ce0002d2a5cb3ffb276c90a5622a171282d7d80066e306080916db6","tbs_fingerprint":"819c0ae03795230ea4eada083ce6f371508e48b9f370fc499b0ebb01913a40b9","validation_level":"OV","names":["inbox.google.com","mail.google.com"],"redacted":false}`,
		},
		{
			file:     "wildcard.cert",
			expected: `{"version":3,"serial_number":"294647233722814712754417658626119973106162","signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"issuer":{"common_name":["Let's Encrypt Authority X3"],"country":["US"],"organization":["Let's Encrypt"]},"issuer_dn":"CN=Let's Encrypt Authority X3, O=Let's Encrypt, C=US","validity":{"start":"2018-07-03T06:08:13Z","end":"2018-10-01T06:08:13Z","length":7776000},"subject":{"common_name":["*.19670306.xyz"]},"subject_dn":"CN=*.19670306.xyz","subject_key_info":{"key_algorithm":{"name":"ECDSA","oid":"1.2.840.10045.2.1"},"ecdsa_public_key":{"b":"szEvp+I+5+SYjgVr4/gtGRgdnG7+gUESAxQIj1ATh1rGVjmNii7RnSqFyO3T7Crv","curve":"P-384","curve_oid":"1.3.132.0.34","gx":"qofKIr6LBTeOscce8yCtdG4dO2KLp5uYWfdB4IJUKjhVAvJdv1UpbDpUXjhydgq3","gy":"NhfeSpYmLG9dnpi/kpLcKfj0Hb0omhR86doxE7XwuMAKYLHOHX6BnXpDHXyQ6g5f","length":384,"n":"////////////////////////////////x2NNgfQ3Ld9YGg2ySLCneuzsGWrMxSlz","p":"//////////////////////////////////////////7/////AAAAAAAAAAD/////","pub":"BF9wBueiWtjBCpYnFzZlSAPyPiEDvQmj22avvmRw1EOLz4nhqHOyiXDoHEH+49XGjf4ZYGM1WCECjKjptG6eYN8Qnnjqs5T7J7jDPo+P6GtP6P2hzT52w/Yf+nSIHuVcbQ==","x":"X3AG56Ja2MEKlicXNmVIA/I+IQO9CaPbZq++ZHDUQ4vPieGoc7KJcOgcQf7j1caN","y":"/hlgYzVYIQKMqOm0bp5g3xCeeOqzlPsnuMM+j4/oa0/o/aHNPnbD9h/6dIge5Vxt"},"fingerprint_sha256":"ba000592502c3cd301e9a69ebbee24359ddde5d5e852ff263a58f8285c140132"},"extensions":{"key_usage":{"digital_signature":true,"value":1},"basic_constraints":{"is_ca":false},"subject_alt_name":{"dns_names":["*.19670306.xyz","19670306.xyz"]},"authority_key_id":"a84a6a63047dddbae6d139b7a64565eff3a8eca1","subject_key_id":"b4314d8eadce8cffceeda5c0e8e99b75809bcf34","extended_key_usage":{"server_auth":true,"client_auth":true},"certificate_policies":[{"id":"2.23.140.1.2.1"},{"id":"1.3.6.1.4.1.44947.1.1.1","cps":["http://cps.letsencrypt.org"],"user_notice":[{"explicit_text":"This Certificate may only be relied upon by Relying Parties and only in accordance with the Certificate Policy found at https://letsencrypt.org/repository/"}]}],"authority_info_access":{"ocsp_urls":["http://ocsp.int-x3.letsencrypt.org"],"issuer_urls":["http://cert.int-x3.letsencrypt.org/"]},"signed_certificate_timestamps":[{"version":0,"log_id":"23Sv7ssp7LH+yj5xbSzluaq7NveEcYPHXZ1PN7Yfv2Q=","timestamp":1530601693,"signature":"BAMARjBEAiBQQA3QA72QDGAxud5xgU3a14To64NYQrxjoO+2h9Z+WQIgbGm0nJ3WlrE+Mr3zJx0r1Q6qMEV1v0MPH3jpdvYL6RA="},{"version":0,"log_id":"KTxRllTIOWW6qlD8WAfUt2+/WHopctykwwz05UVH9Hg=","timestamp":1530601693,"signature":"BAMARzBFAiAbHwyeNNhedTQKGL2voPrMCgvH8/gvUBlmCmY8tBiFVAIhAN6xelB/jz+pn9Uz30Yj9bcUtkk5JtsyKJO65yBmNeGv"}]},"signature":{"signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"value":"eTVX9Bl2qJyt76Mf6FYJwMHXlZ5OKXnBgs5DWyHl61srhisVy89MJlMU8vsJ+su7UFUqlN0yULfS/2hCKJYiZY/b+Dh4UibDxwZnYd6XmWGp+0WFObRhvQU7+OHAjcvqrSR1Y0uiKHnMB+YnM+o6WADZPyKKL38Nit+OMLMhIO5SFNYgw9XcsUR5UgZYWVMNDC77jMobsG5cF7uslfVdx8O0wmfIniVp4Awri2vDq037EnhyQQEjC/Vwc/KcKnlnElg2/s7M0fqjjkhN6J4qoF8It+teX7MATZ3lwEC7VdaCOxcS2v+z3hONE2bBKFmVMmFtIm+j4PxsF7gFEgTKEA==","valid":false,"self_signed":false},"fingerprint_md5":"7bf35fc5ecbde6b8ae46cba44fd4c2fb","fingerprint_sha1":"67ec38340211a7f00fb97a3d46955bbff3997f5c","fingerprint_sha256":"8aa4d2069c12fc0f3e1bcd3a6c5ffdd30797415370664d3b13abaa41a7706655","tbs_noct_fingerprint":"054d3f4bfae05fbab29c27277fd2795b9ae5912696214832da2a25e54878456a","spki_subject_fingerprint":"d9de57368d591fdabbb5e209e75933f227915fc1bb5a0531efa37d39003571f9","tbs_fingerprint":"c7af07c3bfc4e9fcc8fdef4e94981064a644155979c38cce618e3857c7a698a1","validation_level":"DV","names":["*.19670306.xyz","19670306.xyz"],"redacted":false}`,
		},
		{
			file:     "intermediate_ca.cert",
			expected: `{"version":3,"serial_number":"53","signature_algorithm":{"name":"SHA1-RSA","oid":"1.2.840.113549.1.1.5"},"issuer":{"common_name":["StartCom Certification Authority"],"country":["IL"],"organization":["StartCom Ltd."],"organizational_unit":["Secure Digital Certificate Signing"]},"issuer_dn":"CN=StartCom Certification Authority, OU=Secure Digital Certificate Signing, O=StartCom Ltd., C=IL","validity":{"start":"2009-01-01T06:00:00Z","end":"2019-01-01T06:00:00Z","length":315532800},"subject":{"common_name":["StartCom Extended Validation Server CA"],"country":["IL"],"organization":["StartCom Ltd."],"organizational_unit":["StartCom Certification Authority"]},"subject_dn":"CN=StartCom Extended Validation Server CA, OU=StartCom Certification Authority, O=StartCom Ltd., C=IL","subject_key_info":{"key_algorithm":{"name":"RSA","oid":"1.2.840.113549.1.1.1"},"rsa_public_key":{"exponent":65537,"modulus":"tsPUsg93bTkr460eex85ipfFY2+Sst5C4qnVc+0bNyLLKch3WLP5UNoCwx7kZ9oDc89nv3yZmRDEpcNWTaJ1399vp5uy5y2hj2A3k8kqeiv/z4/YSZgDcfby4hryUU62iX2ZgY2CIVeV1juT9dbG2hrpgXUGlLct1GLf1jawsp6BWuyDcEZGhtpoKaTwtkIa2Fh5cKFsTL0pF4mRjlt2IMA3FUihVvhxFKje4zQTOcZ97PDghNXF3OHHsd41OcgHGV++uMuUx3QMhjDc/tkCAamXCNn5TbAPLUFN59a73jODKWbS6KqZYufRde/yMNVLxjSfLuW8O26JBhjVGVSrDQ==","length":2048},"fingerprint_sha256":"52d7a8a7feae494240aca02fde6c1f63a48208cdb7f401f7073b017cab118e24"},"extensions":{"key_usage":{"certificate_sign":true,"crl_sign":true,"value":96},"basic_constraints":{"is_ca":true,"max_path_len":0},"crl_distribution_points":["http://crl.startssl.com/sfsca.crl"],"authority_key_id":"4e0bef1aa4405ba517698730ca346843d041aef2","subject_key_id":"a1e19e4525794d06d902179282d53089722514a0","certificate_policies":[{"id":"2.5.29.32.0","cps":["http://www.startssl.com/policy.pdf","http://www.startssl.com/extended.pdf"]}],"authority_info_access":{"ocsp_urls":["http://ocsp.startssl.com/ca"],"issuer_urls":["http://aia.startssl.com/certs/ca.crt"]}},"signature":{"signature_algorithm":{"name":"SHA1-RSA","oid":"1.2.840.113549.1.1.5"},"value":"DIngqsHHtwEfKGFt5T+/yYVWRPNXnmBegIdQIfoXYOki95lgbffXQ1To0bziNOFNJ8xb+n+LfWOscI4y4Er+yduvTwbvDsoaeK5Do6ylXQrSRJmnmvjbgRnlBboUzslP9CPmI40t+jOplGNhuqVrxxg4GAdn1mXkFFMuGDrsxWTNhPNRbBfaEdJ6Ne9ATTkCCuuRs+ykRa/wkGXp0BaHeCIqDrI2aBnPrJFDIdK7CGmRLxhORh2o3iRUaUhUBhvKIsEZUn6e7HhGI826lb/ZZBhc4rxvilin7Piq4i2iuJutJVVGMoCGPimH73fIS9bJ4KOwwb43QUJY6djnhkYTqS839Jmu3uGScHDh3knFgLHmlay7Xbs9yF0NP6vjDLWqyftEIz8rXT0ZAaOnhIkc4qRpvsmBrNS+0iC9ASlbst9K8liq0M9ODaT8Yr5Zlu5o5y0RGCQNH6MOKRsDD1UL7N/cmL5JBofh3echWnNDN0R188lI1UPzOdTvdR767rzhD2YxWUPSIr+IdoD3TfNHoHX1fNlSfSPApsNYNhi1RF29PC4W/ML/OMTh3FkqGbjTeVKAAVzT1tyWOTSMiHOApQiGjHMdkN7u6lYPjN4likBMErc2wQvFdV1Sc/Hj2sTptRVjXseHhRBxWA9MwH2x+qOxOk2iyh4MaCplIofb68Q=","valid":false,"self_signed":false},"fingerprint_md5":"5dacd34e815e72e8bfc64a9edda63ca0","fingerprint_sha1":"9850463b55049f836cd63f69b30bd9e2c64d4274","fingerprint_sha256":"f0904797b5b47f1f050c3134a009887d01ff309f03b34a8250d244cb7040ee45","tbs_noct_fingerprint":"39063636c4293868327b870d4eb231d19162d7c9e270f5cbe5459ab4b61371ae","spki_subject_fingerprint":"4efa756daf72b2260d4910aa77d787d12ab3474977f578656f2f0f954b604417","tbs_fingerprint":"39063636c4293868327b870d4eb231d19162d7c9e270f5cbe5459ab4b61371ae","validation_level":"unknown","redacted":false}`,
		},
		{
			file:     "unknown_sig_alg.cert",
			expected: `{"version":3,"serial_number":"20081172477449677146523959297","signature_algorithm":{"name":"unknown_algorithm","oid":"1.3.6.1.4.1.12656.1.36"},"issuer":{"common_name":["Корневой удостоверяющий центр"],"country":["BY"],"locality":["г. Минск"],"province":["Минская"],"street_address":["ул. Советская 9"],"organization":["Министерство по налогам и сборам РБ"],"organizational_unit":["Отдел информационной безопасности и спецработы"]},"issuer_dn":"OU=Отдел информационной безопасности и спецработы, street=ул. Советская 9, L=г. Минск, ST=Минская, C=BY, O=Министерство по налогам и сборам РБ, CN=Корневой удостоверяющий центр","validity":{"start":"2005-03-02T07:57:35Z","end":"2019-12-26T21:59:59Z","length":467647344},"subject":{"common_name":["Рабочий удостоверяющий центр ЭС НДС"],"country":["BY"],"locality":["г. Минск"],"province":["Минская"],"street_address":["ул. Советская 9"],"organization":["Министерство по налогам и сборам РБ"],"organizational_unit":["Отдел информационной безопасности и спецработы"]},"subject_dn":"OU=Отдел информационной безопасности и спецработы, street=ул. Советская 9, L=г. Минск, ST=Минская, C=BY, O=Министерство по налогам и сборам РБ, CN=Рабочий удостоверяющий центр ЭС НДС","subject_key_info":{"key_algorithm":{"name":"unknown_algorithm","oid":"1.3.6.1.4.1.12656.1.37"},"fingerprint_sha256":"d8de1ea1ae19d1760a0e0157343094c7e0d298e756601a796ec32d168f6a6d5b"},"extensions":{"key_usage":{"digital_signature":true,"key_encipherment":true,"data_encipherment":true,"key_agreement":true,"certificate_sign":true,"crl_sign":true,"value":125},"basic_constraints":{"is_ca":true},"subject_key_id":"15335de683fa3ad8d4bbaf9da23436c14d5f6837"},"unknown_extensions":[{"id":"2.5.29.1","critical":false,"value":"MIIBk4AUdZBaC5y7iZqsbDZKaaBbKFOoGWShggFrMIIBZzFDMEEGA1UEAx46BBoEPgRABD0ENQQyBD4EOQAgBEMENAQ+BEEEQgQ+BDIENQRABE8ETgRJBDgEOQAgBEYENQQ9BEIEQDFPME0GA1UECh5GBBwEOAQ9BDgEQQRCBDUEQARBBEIEMgQ+ACAEPwQ+ACAEPQQwBDsEPgQzBDAEPAAgBDgAIARBBDEEPgRABDAEPAAgBCAEETELMAkGA1UEBhMCQlkxFzAVBgNVBAgeDgQcBDgEPQRBBDoEMARPMRkwFwYDVQQHHhAEMwAuACAEHAQ4BD0EQQQ6MScwJQYDVQQJHh4EQwQ7AC4AIAQhBD4EMgQ1BEIEQQQ6BDAETwAgADkxZTBjBgNVBAseXAQeBEIENAQ1BDsAIAQ4BD0ERAQ+BEAEPAQwBEYEOAQ+BD0EPQQ+BDkAIAQxBDUENwQ+BD8EMARBBD0EPgRBBEIEOAAgBDgAIARBBD8ENQRGBEAEMAQxBD4EQgRLggxA4r1ukxR4jQAAAAE="},{"id":"2.5.29.2","critical":false,"value":"MCQwIoAPMjAwNTAzMDIwNzUyMzdagQ8yMDIwMDMwMTIxNTk1OVo="},{"id":"1.3.6.1.4.1.12656.5.4","critical":false,"value":"MCQwIoAPMjAwNTAzMDIwNzUyMzdagQ8yMDIwMDMwMjA3NTIzN1o="}],"signature":{"signature_algorithm":{"name":"unknown_algorithm","oid":"1.3.6.1.4.1.12656.1.36"},"value":"AMJt+Q1hAi6QOlCoPytnDPgPuQgIVUoOjrt0Zu/AcNg1P1iwCC/VLeQV8TE=","valid":false,"self_signed":false},"fingerprint_md5":"0c5eec266f5a07159ea462dd4105c70f","fingerprint_sha1":"e059c2c8c2bafe691a8df2b207cbe33f783d5c44","fingerprint_sha256":"69e62e352bf65ba7b7aa8db904b5c0eaa1cf160d9873f6a7d09c465d109accac","tbs_noct_fingerprint":"7cf4d80eafa8d7d7e5e6b72d1ec69df511081224aa0a2ad98600abe28b1f91f0","spki_subject_fingerprint":"4e6479164447cdbde6e35874150de7ba67927305c3c12f9acb3c2e5f493574d5","tbs_fingerprint":"7cf4d80eafa8d7d7e5e6b72d1ec69df511081224aa0a2ad98600abe28b1f91f0","validation_level":"unknown","redacted":false}`,
		},
		{
			file:     "qwac.pem",
			expected: `{"version":3,"serial_number":"202093337738244911112370","signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"issuer":{"common_name":["Buypass Class 3 CA 2"],"country":["NO"],"organization":["Buypass AS-983163327"]},"issuer_dn":"CN=Buypass Class 3 CA 2, O=Buypass AS-983163327, C=NO","validity":{"start":"2020-02-04T14:05:09Z","end":"2022-02-03T22:59:00Z","length":63104031},"subject":{"common_name":["qwac.prod.vipps.no"],"serial_number":["918713867"],"country":["NO"],"locality":["OSLO"],"organization":["VIPPS AS"],"postal_code":["0150"],"jurisdiction_country":["NO"],"organization_id":["PSDNO-FSA-918713867"]},"subject_dn":"serialNumber=918713867, organizationIdentifier=PSDNO-FSA-918713867, CN=qwac.prod.vipps.no, O=VIPPS AS, C=NO, jurisdictionCountry=NO, businessCategory=Private Organization, L=OSLO, postalCode=0150","subject_key_info":{"key_algorithm":{"name":"RSA","oid":"1.2.840.113549.1.1.1"},"rsa_public_key":{"exponent":65537,"modulus":"pZhG4M3ej2sh+PdDZdMP6mW2w0Ulw11O6xg2NWaU4qypfggxS+HC5QM65GGyvHZh0BlVTYs1zuIQSxeylitwcoyOLpv1kZtXtvhXjGlnJJJCXOJh6g86WeWrhUxHFOQQtvtFg7ZhaYpeyldabnHcDcyxq3LVQmRL6WQwSQgEHCIlXCSI5+DCcBKr9iZYokq0kAg6jCFJojhUypv/rRYS2C3HBWtlWiw1Ln0BeJVEzXaCyQsmtX/TQb0W4O1YhGmvj7fC+P+mQh4PJqwd2mU5CGjcJWLdd664TudjU8uDiR7/VgwaCbi0m8ugcJNxvZ3/yLElj95aHY6gKG+rmciIGQ==","length":2048},"fingerprint_sha256":"7e0b4098d838ebe5238997c5418ea20b96a1f7e9b643293885197d609d09e77c"},"extensions":{"key_usage":{"digital_signature":true,"key_encipherment":true,"value":5},"basic_constraints":{"is_ca":false},"subject_alt_name":{"dns_names":["qwac.prod.vipps.no"]},"crl_distribution_points":["http://crl.buypass.no/crl/BPClass3CA2.crl"],"authority_key_id":"22302ed2fbf64bcac0b83bd204c4e972e6979b0c","subject_key_id":"a002f1a7fd4a9e9932efeebaa1a3aa1e2ee7eec5","extended_key_usage":{"server_auth":true,"client_auth":true},"certificate_policies":[{"id":"2.16.578.1.26.1.3.3","cps":["https://www.buypass.no/cps"]},{"id":"2.23.140.1.1"},{"id":"0.4.0.194112.1.4"}],"authority_info_access":{"ocsp_urls":["http://ocsp.buypass.com"],"issuer_urls":["http://crt.buypass.no/crt/BPClass3CA2.cer"]},"ct_poison":true,"cabf_organization_id":{"scheme":"PSD","country":"NO","reference":"918713867"},"qc_statements":{"ids":["0.4.0.1862.1.1","0.4.0.19495.2","0.4.0.1862.1.6","0.4.0.1862.1.5"],"parsed":{"etsi_compliance":[true],"types":[{"ids":["0.4.0.1862.1.6.3"]}],"pds_locations":[{"locations":[{"url":"https://www.buypass.no/pds/pds_en.pdf","language":"en"}]}]}}},"signature":{"signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"value":"C6EnzHU7tGVa2HUw0Y3KaRtgSkF3FNAsO63VRac/SZMykM60bM9nuwdy46/o01iQ+wi+P/kS5r6UYIBOwLOmv6PrMuj+nV3YhADI9/A1R4MqEjKWHzVefTXUT6vWOm7JDf2n4H3wdh/LxdfjxEn01/NcCPh+HEgatldcoXpnirVKctO2Kgg5dD2uLWtPQixr2aJQx+4wALCBG7cwKmp0M9CLJv35+O2/1dMwhm95NfpcX6t53F7M9720fTeFTYALX1jdN2SxA7VyHqhkc0poTNtKtutRkMMWkwcDSz/FD0NMjJdsaVIJ+bdB7gh7JT1hd4CBJDKRhNRq9aSGGIcEeQ==","valid":false,"self_signed":false},"fingerprint_md5":"ed91f4dc129bb1e645e36454b4955fd6","fingerprint_sha1":"f1b7533029586920ee56df926bc59dcd8cfa3630","fingerprint_sha256":"f42775eeb4baa39ab4ba0e3a37ee2f30a41267274ea20a75ae2721cae39f9a83","tbs_noct_fingerprint":"cff7cb3009a22b725e4d3d71762c377cbdefd196cff2712a0893e2c29870b320","spki_subject_fingerprint":"b4e3dff7dbac7fa5744f916ddaac9bb7ac09f6914c523d8cd356b543b621802c","tbs_fingerprint":"e5d2338b23acb820d285a04b800aa4f9fc162c8c919cb2b957f2b2209848a0b2","validation_level":"EV","names":["qwac.prod.vipps.no"],"redacted":false}`,
		},
		{
			file:     "etsi_qc.pem",
			expected: `{"version":3,"serial_number":"9591198274709138036589902159","signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"issuer":{"common_name":["Development Sub CA"],"country":["PK"],"organization":["Development"]},"issuer_dn":"CN=Development Sub CA, O=Development, C=PK","validity":{"start":"2019-09-25T09:37:57Z","end":"2029-10-26T09:37:57Z","length":318297600},"subject":{"common_name":["Muhammad Bilal Ashraf"],"serial_number":["578611675"],"country":["PK"],"organization":["Development"],"given_name":["Muhammad Bilal"],"surname":["Ashraf"]},"subject_dn":"CN=Muhammad Bilal Ashraf, SN=Ashraf, GN=Muhammad Bilal, serialNumber=578611675, O=Development, C=PK","subject_key_info":{"key_algorithm":{"name":"RSA","oid":"1.2.840.113549.1.1.1"},"rsa_public_key":{"exponent":65537,"modulus":"2HPVolNvA0qVuwXPcXIdra/W/VOLzx5RyRjAHUC8ssYKPLJ5rNjUcAFrIMRBELVw1B+Sr3/671cDsh12nFkO4KfCpprvG9gpV2yLZPNhpUPqxpbXa6H6VQv4PYNHuf75kPJzyn2dkhw/RGNfiN9b/qM4LSxHzlrOe+gjN7uSaLEctr16v7lu650lbNC29XfG9FuRKeHAB04WoFtge6P3XwvRkHTVvcUjx0XSRD3Fbcvi/SqKZStFLN382Xp/uA7S+kX0eVHHyIgQyEydOq5lI1mTRCsJn0vOXav2YgZiHGvpDMzXPz/j/iAFblLmGeNFRUQDIrwTYUEfdGjBGOAlVw==","length":2048},"fingerprint_sha256":"bc898e576ca5b03513505d6433e91b4ada07f86a6ce3412d088db9580b13500e"},"extensions":{"key_usage":{"digital_signature":true,"content_commitment":true,"value":3},"basic_constraints":{"is_ca":false},"subject_alt_name":{"email_addresses":["bilal.ashraf@gmail.com"]},"crl_distribution_points":["http://dev.com/ca.crl"],"authority_key_id":"30cd83a736aca535ff211b37406eb2cf5f1c032f","subject_key_id":"5e3b7f1de8d5587eee26b3c792e65ac10e5fbb9d","extended_key_usage":{"email_protection":true},"certificate_policies":[{"id":"1.3.7.8.9","cps":["https://www.dev.com/repository/"]}],"authority_info_access":{"ocsp_urls":["http://dev.com/ocsp"],"issuer_urls":["http://dev.com/ca.crt"]},"qc_statements":{"ids":["0.4.0.1862.1.1","0.4.0.1862.1.3","0.4.0.1862.1.2","0.4.0.1862.1.4","0.4.0.1862.1.5","0.4.0.1862.1.6"],"parsed":{"etsi_compliance":[true],"sscd":[true],"types":[{"ids":["0.4.0.1862.1.6.1","0.4.0.1862.1.6.2","0.4.0.1862.1.6.3"]}],"limit":[{"currency":"EURO","amount":10,"exponent":2}],"pds_locations":[{"locations":[{"url":"https://dev.com/pds/en/pds.pdf","language":"en"}]}],"retention_period":[10]}}},"signature":{"signature_algorithm":{"name":"SHA256-RSA","oid":"1.2.840.113549.1.1.11"},"value":"DyWYTIzvGbzIbUbfe0mHSNxjoacuhWWQLhyX/UfHZ5hdYL7osIvwvWu81hGiGK9Eo0279W0YexJ4qp90YIzG8kjKvK7XIbFLmYnCf7+8sXHcvH9w/b8W11cTWmC2+xuYgxCWvHkGwWVpEpZlkDc+YYjilUVQ7wIcingpT98Tek36RIZ8mcNqkXUTrCaWt9Ra4h732J87MSWydifEMYUi+fSKttw7cjBzf6Q5XFkWY0uQtY087EIRldezwa9CZASStaEVzQ7UTsOzLSbmYEQzKK8siO6Z+RjV86ZU47uSZ2cC++/SQBufAQ0Ch/tnN2O3vACfA30QhQblWHe9Wd4taA==","valid":false,"self_signed":false},"fingerprint_md5":"173780910e4430a16d0e7a4ed6667b9f","fingerprint_sha1":"ce69f32ca243df47f6fccb985d6d340b15d5a827","fingerprint_sha256":"a5885ab12e6260345007884baa9f1ca7343719d80381e3a7653be314e80dea34","tbs_noct_fingerprint":"5753c966f66d7db686320109cc4f79553fa25aa45917b8326aab7e9a42507f3b","spki_subject_fingerprint":"af9c1632cdf9bc7b1041ca90006c6956b44cfc0b224ff0c19228b980e8e1b280","tbs_fingerprint":"5753c966f66d7db686320109cc4f79553fa25aa45917b8326aab7e9a42507f3b","validation_level":"unknown","redacted":false}`,
		},
		{
			file:     "mldsa44.cert",
			expected: `{"version":3,"serial_number":"1","signature_algorithm":{"name":"MLDSA44","oid":"2.16.840.1.101.3.4.3.17"},"issuer":{"common_name":["MLDSA44 JSON Test"],"country":["US"],"organization":["ZCrypto Test"]},"issuer_dn":"C=US, O=ZCrypto Test, CN=MLDSA44 JSON Test","validity":{"start":"2026-01-01T00:00:00Z","end":"2036-01-01T00:00:00Z","length":315532800},"subject":{"common_name":["MLDSA44 JSON Test"],"country":["US"],"organization":["ZCrypto Test"]},"subject_dn":"C=US, O=ZCrypto Test, CN=MLDSA44 JSON Test","subject_key_info":{"key_algorithm":{"name":"MLDSA44","oid":"2.16.840.1.101.3.4.3.17"},"mldsa44_public_key":{"public_key":"bGHpXvoosq2cxRHy1voee/mECzcplXgBuA6fGNI0ua8IC3G7pktCyYMoG3gdVzuMyNw6ZR3L+2qTnt5ze6z0ZcmZQpTrCFGu5JD7SVtGowQJvdojFOlt0WXjIIWwUJMPIeqZOnjo/1HbbiVTlcVqlUb/q74i/elaS+MNvY+aFTD2j/0BJfyQ1QA/Gc1CMWM05qWLEtfwK4TksJvr/K3YemJIDiBfUP4DvUxGZICK+OSXoN0Zx7492NFjFBzGU/hKSHSgJTKXkKc50L+laUTl2I+FYbH6TnzSCMfvK6y3CJdXjLNgAdee4vIxaQEzFJTSi7xkgfgWiEeF9jQED0LNpSP3rsIIfGuwuKNz1Yvd/ssoWQ3YM5nqWF85Ws/ks/s66U+BmIskx10WvfMqcleeT6mJiEtvybU7iUCPUbVfNOrP0uLx7Y5RYwDsD0zBdzfe73QEQBH3xuOVTfNTbdULA3QcgpmhPAlMuTqU1ArYtCcjyVdtr3iEu8EcBIt3TC5vuW9MKjTUmIGnp5eF+UDY6JkzQ96/NAe5Ot32HPFhHL77qTSEvyD8xS+yMiC6Ex83+TU6HliYxus0lwCnT0LwqiW0hzb2p+ckLee1YPAO8F4tkzBvm81yvLFP51aDEXa6KN5ywrpR4GXyTQK4+tqZybP/asmTgIOisR/UglN9aJblDE+BZZxoXyWqeCD+ZPqq4XpAwFlDX++4HVwTXRhY2RTocSyW2PPStbgTgjJIeQ3w9Q9+2npoYTLb8nv616cvTy8UaulIIKVK3Q3JaecfzZcyd6DRkwkUdBOSPBU2r7iyEHo2H2knm9zTFB0OTzLIvSg0zfH4CQiJ7cSlfw4sVH6mweuHAqMYOvdSGOgDoVw57LEf4F9UycwIikiBYVEDhsjhYDbPzee8WJXZOUUDkIDoRfS5lrmfOvNBBnjDUvvnvOEP53QrYMQ2Ccl2sO+dl0E0M8+3mhNf7smlQ02ECPAtYZJXmKiD9RF4BPYWFaRaca+P41oetSqF6xZSm5eDK/lN5uHCGd9KLGi1Tti9GNxo67cxMI8Rav+zL/qFX90XJp5j2D7HIUNWHnIS0bwY9Ajym1mkyanO1ngM6T6T8fprYqvJfFd8b/2VZ3TRQrzzvi7EP9fWOpyl8+fw0gvILYUqvLyldeRmIn7SKbDOGhT4QglakBOC9zIYpM0Igz4gSESrzrigwyPcjnUUpUmYcMPFM/u5z09IlwxAtfFuPV2v36VihVBf08lQgThOD0/7Ylax0GIklnZWbU7DCZXQV5Av+R7cFaClVPOlZdDkt4+Uhh8npnm7Fylvu3V2EnqTPIFm5OOjNKMkTv4UVhvK0gL4yCU849hQ0mMP9bL5q3jdtsUpRC+gWr3mZoPCalhlZ7lanJBtQcy2BpkgsmMkY82Pe2VnyxLsaBLxH2MmyTQ2wzJAhq8RxOTCwgFoJMUNMOaV1Sl6JLMm1KbHX2Fa61wXKDH2bRSLJDh8i1wI6Ex+ZiZrFH4YBG+U+Pp3PPL6qNvN6mRjeMK3tT3wAM6FEwYwSNiLk7INeiee/s34verKaLc41CyV+S6zu+aY6QwgzaJTcbVaDO5Ik0xRlbKBI/peIu+xH6DHmgZuvMf40nqtnTzWTi+KDPFnW9Nnb1kgSG6IG5u6UeuPPjwA/5fYD5arPvjP7tLT9NCbDYRBlQZKbDObaweYzMqTKBUBc7W3sjR9IhjBSvoNJlK1Aoo9yZx4JOqSmDVxNXWRvFd3Pw=="},"fingerprint_sha256":"823560be5546e4190cbd510a8d97968f38cda0b367f0cc9d6ce15d0d16680463"},"extensions":{"key_usage":{"digital_signature":true,"value":1},"basic_constraints":{"is_ca":true},"subject_alt_name":{"dns_names":["mldsa.example.com"]},"extended_key_usage":{"server_auth":true}},"signature":{"signature_algorithm":{"name":"MLDSA44","oid":"2.16.840.1.101.3.4.3.17"},"value":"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","valid":true,"self_signed":true},"fingerprint_md5":"3bc0f52a03cedb15cef118c5859c228d","fingerprint_sha1":"d5d3562649e0c10a869526ebbed59d1941cdfaf9","fingerprint_sha256":"318c88e79ff8dea6241a43e0410cde9c267229c9fae966d4a506c68e0a2fe867","tbs_noct_fingerprint":"ebdc16e940943dbbe7f56a04f0022af95a99c92a55a79d5664dc03f63338cbfa","spki_subject_fingerprint":"b37312c7201c2695206c902bb57df8c070c4f42c1e9d65421d27106810b06625","tbs_fingerprint":"ebdc16e940943dbbe7f56a04f0022af95a99c92a55a79d5664dc03f63338cbfa","validation_level":"unknown","names":["mldsa.example.com"],"redacted":false}`,
		},
		{
			file:     "mldsa65.cert",
			expected: `{"version":3,"serial_number":"1","signature_algorithm":{"name":"MLDSA65","oid":"2.16.840.1.101.3.4.3.18"},"issuer":{"common_name":["MLDSA65 JSON Test"],"country":["US"],"organization":["ZCrypto Test"]},"issuer_dn":"C=US, O=ZCrypto Test, CN=MLDSA65 JSON Test","validity":{"start":"2026-01-01T00:00:00Z","end":"2036-01-01T00:00:00Z","length":315532800},"subject":{"common_name":["MLDSA65 JSON Test"],"country":["US"],"organization":["ZCrypto Test"]},"subject_dn":"C=US, O=ZCrypto Test, CN=MLDSA65 JSON Test","subject_key_info":{"key_algorithm":{"name":"MLDSA65","oid":"2.16.840.1.101.3.4.3.18"},"mldsa65_public_key":{"public_key":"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"},"fingerprint_sha256":"8694d3ec6958ba64d81bb25d5de2a754f8039b7294868745554bc1546c0e2b04"},"extensions":{"key_usage":{"digital_signature":true,"value":1},"basic_constraints":{"is_ca":true},"subject_alt_name":{"dns_names":["mldsa.example.com"]},"extended_key_usage":{"server_auth":true}},"signature":{"signature_algorithm":{"name":"MLDSA65","oid":"2.16.840.1.101.3.4.3.18"},"value":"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","valid":true,"self_signed":true},"fingerprint_md5":"71c01ee8e7c3bf06411a08e90c6c695f","fingerprint_sha1":"9ee990c3229b652722c70c29e5d57c9e7bae2e69","fingerprint_sha256":"504804b5c7b07591d4a6c2812c96288cc3fa06997ca1acdd7a247e510220f23b","tbs_noct_fingerprint":"f0399940fe7a2134e5cbde8fdc2bebbe6368acf9cc4a6dcf4403cab50dd38734","spki_subject_fingerprint":"cf3dc2a843cb9d8ee4d796d11f5d26f475cb9c0b459cf3ab8c1cd3af4f713649","tbs_fingerprint":"f0399940fe7a2134e5cbde8fdc2bebbe6368acf9cc4a6dcf4403cab50dd38734","validation_level":"unknown","names":["mldsa.example.com"],"redacted":false}`,
		},
		{
			file:     "mldsa87.cert",
			expected: `{"version":3,"serial_number":"1","signature_algorithm":{"name":"MLDSA87","oid":"2.16.840.1.101.3.4.3.19"},"issuer":{"common_name":["MLDSA87 JSON Test"],"country":["US"],"organization":["ZCrypto Test"]},"issuer_dn":"C=US, O=ZCrypto Test, CN=MLDSA87 JSON Test","validity":{"start":"2026-01-01T00:00:00Z","end":"2036-01-01T00:00:00Z","length":315532800},"subject":{"common_name":["MLDSA87 JSON Test"],"country":["US"],"organization":["ZCrypto Test"]},"subject_dn":"C=US, O=ZCrypto Test, CN=MLDSA87 JSON Test","subject_key_info":{"key_algorithm":{"name":"MLDSA87","oid":"2.16.840.1.101.3.4.3.19"},"mldsa87_public_key":{"public_key":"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"},"fingerprint_sha256":"795d0549bbc3a1abbaa8f5339c07ac97e2da13f8de59acdd49430cd45a46d0a1"},"extensions":{"key_usage":{"digital_signature":true,"value":1},"basic_constraints":{"is_ca":true},"subject_alt_name":{"dns_names":["mldsa.example.com"]},"extended_key_usage":{"server_auth":true}},"signature":{"signature_algorithm":{"name":"MLDSA87","oid":"2.16.840.1.101.3.4.3.19"},"value":"LoIgMGy8NzSjM8yKludf0uAgFcCpvj4XFlQSGUEcQy0kCIY781pumn4gEQreMjVlxGnuqFKNaigkfJCWNber9Lt51YcNVOmltMUKDXKQIWfYGKJBCaxmKTwzMzqXNizh9f+CKglr4fLwASpWpXnKUlw/E5dsc3JJ+H5u1BVMGAH9f01TFCiPKvjaFwQd6PVbBRuwi95QOXZLg2a6txVWhA4Nl4IQL6rwFi7/q8I7sYQ0MEq+EYhP01DafOtrQ2oQZAyRcCZIqilXQclg6SCslmAkW5/0pUgGqV5IXgfGRYmshQ3neT5ApgimtSdbbCuNU4VLgx7EF2sBn55pVKNGfSWOqw66e3bdRGTAjNjFMaayAQDeJsqB2hDI5FUvGtV3+LKycfTYo9C0KqQNRxWgaDPdrtWk8vVlhZSwWRvqBEInnwNUNjKSzCo0UbjD62B9GFzTu2+30EX094O0lqb+R8DXHL0LTKm36vi0ZpgyLK6roXtYAyhGkHf4ehhHWh5Y19+Q97v0StbMNfVhRt+8u3qJR6cvuwWeOxmMRpE9J32DXvExbMFs9bfrzUE13xQ75/21bHgMVghwVHCkm4df3Eva1YLTbgZk48GYLBEQemyoir+Yi+Q8qyatnxN+9rAoiC6AKQy5X2O8utd7enTgsuJpuFdc7REYc5UGwHcEU6M5VfXGZR4wfvA6ejGk739+DH/FK2xFd8MCkg5aVXMJg8qyw6ALteWSPhYjSAXjC8kqwYTuyZWEUxEhEOVOXL5gs4McytVkpwIrkr7XxsJQIFmJnOVBivEm7CqL6YSK8GZuuVzx2RMT2BUVcypGbiVv/lHgRpW6wtw7eLbVGwZ1iHaolbJEZtBuLKNvBT2rg28eOhYCYKlZFASx28Pr6Ka7uVO+N9xRAokmHRNpSvIquW2rbnTFGcW3kV8iwJtc/Nw9oY2Oog1JKooGXgyz0B5CtKS3xx/+hkiAoudGnFhWtvOkCrpWQr1kalOWAX93rg+zNJcD3KPhVAzIkyynO3Dstb1hNg/UenZgRmbgDXzLy3hok/G7Z/7M3TTt4ggvDYMJtrH0bBHAqVML4ylRQhvyoOpj2+I8VNWmCHWIVPXAVXOOd96rYOU6GpehdaLVPuq7WM8me4+5/2hiimg8IN6LF7Mx42T1O5YhMfzoaDsJ0tt4bNmVnDwYICr0YNtj+WhIvlIPS3pJo+RIbaWq/+QZ6XOkFwihrluBdI+DXEBH7hzMFTRijm0RLMmlJUQW45ved4IglibIhdmeQ2L0B9Y66OW97fV3i1ZK+XHWR4jqC0jyHRdx3nzXgvy1G1BU/2E5k/srDn1yBM02iiqgY5GmjyFLwrLR+FL6lQNKFLdBlMvNcMuYxovYUaXY5wBDJdH1otZjkcZ7azmcSelkesmbZ0xloD6ggsi4ejpofUKUCmwO6AOkl5z7ekqqZru/You7uX++DnuOv6iczlmqTNUilpSHKLY5sHsUz/zeYGXRngxIgaPt7ws/G7v4tqutH/vdU9coavLbrdcjgLBfPkupdPj5w3QeQ2T7RDI8RvjR3JF4gch5mdjIR6L9fO1YAr0A/bdhwFqbQKH34gv4EnJSSEm8TbihGO8NSmNzmNu3ctNdrFbQuOITVh0YqM35twYggBI8lK5FMcBOs8dh4fWHJp6BENjmozHD+ssd2AJQKCM+36VCGO80iB8kRfI981WoKSPhjuovlSPaN2Qr5/vOHONocFlSmTSP5BEO71Uf990Adv0uMNsVJrRXECHjRnTClIZymBgNh26A7f3g+p3/tdaQTFh7CQAb5jskjdQmb9716f5gWpbx1W3F58Z61rK6WOzWYKK79tXAcLaQgu8XTueLVeFHFFvhsFmevu0tVOWp05l5D3AOivgAztXs8ahUrXYZ5t/zSPRk9QzmKHD0I3WC++zqhRj60Jm2Xc9ceaVHbBr2YjIbqovsR1spHqUpD3VIQUHWoMHFtpIfklPYa854MB0Z/UJ6X07Aj2mjTpgL84NBpTipvDwXzFd0AxDQTOzwXiNgTUQs4yQI86uZsaPFDJ1jBqkkCOEtm80wVz5dU7eeTrooYgp+Q8dTcb5L6lG1RodaxB/MeHHVxpaD/uVgtaSvQDAKmIqkXejapv4vfNO3m7YUTmmTumlQDWlCU+MkytfcN/UtEKObZRKNmGExtNz+WLnduyyxtU73wOEwKhA6Zp6EObsm/zF9gdVS7krGV18Wg+naK2MVfiUaMGWXE9pkbAB6wNUYpH8WTNwS+bVK378XddlrTFoCSR7HrsCbE48CUFsH5q10NI90q1k7AwW2iRx5nanI05ckPYdTj8U2uUBdWMNlKukBJ2IbNce6V8QMdfmSIAo4QFX/YVpMEM15GEWigy/A5/26YL+sFiz+e4iRyXfQZkuMmXthNJ9ICSMnXDBsnj6LTPAWDtkg7LHreRwTGLZ35VWMEbg/3Wl/ZuHdXLON3rNkCGFH7VryEQf7cWK1B+LjJUlou1XR4eVReryfqnELbCf3peU8LXDBYboDluioFV1n4ci2QKo/PsusDZcRjDmQOe+mrp0g7v0P6CZzIArLdXByyCcS/nS7Y1gapCvLd8EpwjxFmVDZUBStQqQ/JFQ/JftVIMWPYKCQMLlVje8Bc0asq3DvQH0cOUN8Ls2Bb7QAKxVHYxmWGqacgXvGVryKefPXKJ0lNZwR/1YMmqN6S30/UnWZR28VKv85Iyw0jYY3GtpXCiemIn4P2TpSRrC4gJRYveIB3WPxY1pMdfH6INS8KOUL47uSnWA1mjS3bzr8x0AjycifhrSEBbXFUuz9mfQw1k8uQZsNZQke/4BMHCeL1HvdkwPJjNrToEt5nYKq/ZSt8rS7kTw+oJZexymR+AVZad/f8bPyDItx1bsZdAPmygNGLZjvYEqF2L0j4E3Tpt1vL0e+cOBq1gdIFbcwIJWekaPKZ3d6AzV7VVoFFXYlIpLhILsDn8+D8NLOklWE//dzAZojSCeAB+HZmc8o0GelnlassYehpLOTtskYIe1+lLLpCrUSE8hLPg/GppXSQqnzoFRNJp7nvra5GTW9q4gdMYhLX+ZCAuR63gDHFyiXURBmxegej7WPQxJSJESARokALjz+pAndCTgLnGSgUSZwWex0oBnyelwH+6zCowcyrJxS6Yp7LnWH9se0ArOerrAOIUA3ZAbVy38d94xVystIRA1N4+2MoUpP6lybm9TC50KoCNpD6/r2zy3QR3bavX6G4Oil12HkjeK82swc7P9Gv/bMqC7yBoori8zHQGu0DvIBqmOPSGRtJJavSGgu2WcLFo/fySCyb2ZJo1o0Wr+M7AXSrsBRkhw618q8iFKSHKY2q+rG+qv5IYvgKrTpctJTmH07VCQV4Rzuv8WQK6EZnfCXyWGn9IJI7r8BlI/DCwMaNU4VeZGsr3B7kGoLy697Y+3xNcTq+58lzee6fLR1fXPjys0f1FvOfArY+oeFRY0rIN78Fx6ItYshzAOdJJkffsJ3kNliz4tvaQC3R6l4cnkx2WVduGbls4yf5Lmg434a0FwoRM4b3XyF+lW/j99TBbnWKjBf/McY+HGajDlTrfAswOJPVNpB5QrfPqerW53xgqc1J0SOLxhBTVWUbELNNHjLzGrkeThbFHNnRku8GvnbM70nC/GEOratF7uFajBDiuVunc25FOV1aH9GezF5Enb81jOKg2qLEUwiJ3Fyq2a/cAhnM1SFibVcSE8YT7yZwQ/Yz1UfxsTKYbUnPAf2d+YJ/kpGbaMaNVjMCJHlLEGqr6FIhl8yIE2LzOZH9gL+4K8MRnLRKHf9iRLZoim0UFPGzDDC/z4xMKxcDiMQRw+ejCus8dSwBaHyg+JJM5fHW6okTWJ0uLfc3PGNHOxeXTg2ekwcMq9iymi/WWDPnnnlZutSszvKJDbo2AO1+QwcunfIT9IhpP6p4lezk7yLUn+PFWIoqekv2k3xLmzdJUrEXrzMpOJEBrpFUZ2f6hnrTJWddCQmT7cGWw5r4rbF4L0hEH7bdyg9ChLUeTAKo9R82BFI1alBJTVszNrU0gqo9NRRr6z/exkTELITHaVtODbVsedGfKcCumoDwgqRsaqRV/a5IUF/vDJcSMgfUz8nqCkyCw22o+LoQ3NfTZSU9wEl9lLk/vx1SrNwDuT0Y80NP+pyMwtvw0F2oOLz9pwkYtCXcn+I5tM84zZytoXrpKmkIWs8Ra65nqY0FdteNS6dzP2QqOoxQLL+PFkRa2Acy9jETedxD1Lb5gFr5bNfCI9BwYy6XxLVHXtZysvtxm9ciDrhB01oGjibAT/Q+ryOrMQ0DSwpilvqwr5eaWNDlZwG+Qsjp1uP6lbY3Up99ReBvPcIZVhUKDaWpFwsHmcFwcOasUVLRUsN/UBSShbIUVUpBvC1f+ROr0No1HL8w5kYDOXfbq+KMOjMPBoJHC0nGRjRgEDUPIEUF1p9m3/UHXc+4tO4FhQPmjMMMP91d4NTlGs3RsO1mQyr7nVjuUj90U5YiXjPE0lueq+vspbyQMxGqAamoTtoneVVDxFIVPU4hNgsWwIROlGC46TVK/4PFG0H+ZBZr4ZwFOKvJrGaY0zMuWUZAmeFDLwFjpx5MpEMoEuQp785enmLC8TYl8TZjeGb6rHMqkKHawDJQI+Nbp7APS+O34MCZABeRE7lWXuffgqw9QQCItND6XZNS4eRTYi0m8jpuQPEl3q/MqnDTC/Kxff3ngyQS6Dp5xX83WF7jWvj4xTqQAOpVo6wg3eGS6LXMhubfydZ8+TNZs7Uk3aezfxUqb6fHAP2wHauLfZwVvPOdcYGIRRjtQnJg/oIM80I4ntP44A/VsDcP4MjYsxeRTzieNmLPeIasT/onDo5sMWgzauAGLkz+MInkDj15A4RCDifRTk6jXYURs4dramM3U+TZL3xevumNA+ooW3e3gVsGqpmlxZe4DkbazMoyApllJn+0N2328YRRtpTKZQV1uG7gx6PfESuWRuYNyZFTdtvS5nX18/UPlSe0rZy7B2XG8MzzX5BQAGCyfMBk3Vc4OzsBaTPiYI5ykP5LSLA5AaAd868XY+PQmlqArriWSOXVremAaA8jZrruE0Ytg3TjufjAFOOKcAvRdYUrCDOLOg87m3ZoFVCgLHNFbG0kAqSBU80gy7h4eexCxzpf4CFlRG5+XSi6aDs3bRKoTcZxWzp8SN7junljyrIqIbhI4S+gr4afvqyDpyvusLLhuAcCwf64Y99e4DNNxAIdM8UWI2eZKQBS4v4UXoSrAM8GlL8UAyzWW00V3KyITNjqLxg9caWWYmZNQPjhrGPkqx9Bm5GiwlpuFOwsE98atlfriqy2TenOcoLWMAhtaPiZBmTnTdBXQqFcaEpo0Jg1bmdkJkFdnRtwy7HMaLu2KkPwW2ZpImQE+6fiUtPfNMoOryQHh4DSwgMCLJlnYqJ+/q+rpL9n3aPRMU11vI+7cc3TYq2ovcMU4YnXb2SaVgtEuswDW4oSkn8rznBgtHpmlWVAcB+GhvluYLRAiVXZcT212xpdAhb1Y0OytJ+qEZHJvMAcHxwG6QhZsHmmOBYLM7n8ZHBnONlGZvoSjTC+JZ6huMbVATtnuGzlxKeIx+15s1NMmOhCL9SRVGzrlMQO1nlv9foxd2VYLTww+nH0pBH9cA5y7E6u4ZG2e2bcjg1B8AdpK9VlghMXxRdq/ugitfx3YkFDBzoPOlsTScXlqS0CjI4cdFbtKY+AcRC0etR3qFUREtFuorQeybLEHGQ48S6+YibxVuBia6MO7KuAKkWWuu1ikymNumzCWGNxY5lvD12eVFyr7n0XZP15R5EcmdojIKGIO1Yggs7aVAYkKdJgl62LlqEtlBw9Y+PcCURpb0XeA2yM3vMcbKzzMyQHibn8gdcwmr5VDCvmTh4eCxCwXwIewqw6doghC0hT62VXtY10Q/DJlAULOJ+BKe2y00shnEHTPT2hwnCd3Clm3VyKk3Q57WSPeZz6PXLRf3+IiLq98Sbo7U373VsUbOm5cyn7jltORwbNcGKZSLmNPQDOuASv6PE1+EIy8c90YwMHEFRVGCt5AoOMTlog5bDzNz+BhIldneQk7DB81h5laK35SpHUqi7/g0wl7jICApLfJ+/x9MaS4QAAAAAAAAAAAAAAAAAAAAAAAAIEx0jKS42OQ==","valid":true,"self_signed":true},"fingerprint_md5":"60c8292137c305d7f5232fbdef6e8b07","fingerprint_sha1":"18ec598e2248a65f56684118627bbc1949eea661","fingerprint_sha256":"f39eadb6b2a76794987682890f4997e2164feb2431f497f9484f72094a965e56","tbs_noct_fingerprint":"feecf845dc88327fbbf9fef38b4aa18cd1af01543b29108262ee17c2b4980312","spki_subject_fingerprint":"1e31e1b8f60e9080e0e1e0052b49dbdd789b1fe6a187719fbd295a4411f930c7","tbs_fingerprint":"feecf845dc88327fbbf9fef38b4aa18cd1af01543b29108262ee17c2b4980312","validation_level":"unknown","names":["mldsa.example.com"],"redacted":false}`,
		},
	}
	for _, test := range tests {
		t.Run(test.file, func(t *testing.T) {
			path := testdataPrefix + test.file
			certBytes, err := os.ReadFile(path)
			require.NoError(t, err)
			p, _ := pem.Decode(certBytes)
			require.NoError(t, err)
			c, err := ParseCertificate(p.Bytes)
			require.NoError(t, err)
			jsonBytes, err := json.Marshal(c)
			if len(test.expected) > 0 {
				require.NoError(t, err)
			}
			jsonString := string(jsonBytes)
			assert.Equal(t, test.expected, jsonString)
			backToCert := Certificate{}
			err = json.Unmarshal(jsonBytes, &backToCert) // should fail
			assert.Error(t, err, "Expected UnmarshalJSON to fail, should not be used")
			jsonWithRaw := JSONCertificateWithRaw{
				Raw: p.Bytes,
			}
			_, err = jsonWithRaw.ParseRaw()
			assert.NoError(t, err)
		})
	}
}

func TestCertificateJSONPreservesUnknownPublicKeyOID(t *testing.T) {
	certBytes, err := os.ReadFile(testdataPrefix + "dadrian.io.pem")
	require.NoError(t, err)
	block, _ := pem.Decode(certBytes)
	require.NotNil(t, block)

	var wire certificate
	rest, err := asn1.Unmarshal(block.Bytes, &wire)
	require.NoError(t, err)
	require.Empty(t, rest)
	wire.Raw = nil
	wire.TBSCertificate.Raw = nil
	wire.TBSCertificate.PublicKey.Raw = nil
	wire.TBSCertificate.PublicKey.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65000, 7}
	der, err := asn1.Marshal(wire)
	require.NoError(t, err)
	cert, err := ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, UnknownPublicKeyAlgorithm, cert.PublicKeyAlgorithm)
	require.Equal(t, "1.3.6.1.4.1.65000.7", cert.PublicKeyAlgorithmOID.String())

	data, err := json.Marshal(cert)
	require.NoError(t, err)
	var output struct {
		SubjectKeyInfo struct {
			KeyAlgorithm map[string]string `json:"key_algorithm"`
		} `json:"subject_key_info"`
		SignatureAlgorithm map[string]string `json:"signature_algorithm"`
	}
	require.NoError(t, json.Unmarshal(data, &output))
	assert.Equal(t, cert.PublicKeyAlgorithm.String(), output.SubjectKeyInfo.KeyAlgorithm["name"])
	assert.Equal(t, "1.3.6.1.4.1.65000.7", output.SubjectKeyInfo.KeyAlgorithm["oid"])
	assert.Equal(t, cert.SignatureAlgorithmOID.String(), output.SignatureAlgorithm["oid"])
}

func TestCertificateJSONOmitsUnavailablePublicKeyOID(t *testing.T) {
	for _, oid := range []asn1.ObjectIdentifier{nil, {}} {
		cert := Certificate{PublicKeyAlgorithm: RSA, PublicKeyAlgorithmOID: oid}
		data, err := json.Marshal(cert.jsonifySubjectKey())
		require.NoError(t, err)
		var output struct {
			KeyAlgorithm map[string]string `json:"key_algorithm"`
		}
		require.NoError(t, json.Unmarshal(data, &output))
		assert.Equal(t, map[string]string{"name": "RSA"}, output.KeyAlgorithm)
	}
}

func TestCertificateJSONNamedCurveOID(t *testing.T) {
	tests := []struct {
		curve elliptic.Curve
		oid   string
	}{
		{elliptic.P224(), "1.3.132.0.33"},
		{elliptic.P256(), "1.2.840.10045.3.1.7"},
		{elliptic.P384(), "1.3.132.0.34"},
		{elliptic.P521(), "1.3.132.0.35"},
	}
	for _, test := range tests {
		t.Run(test.curve.Params().Name, func(t *testing.T) {
			params := test.curve.Params()
			der, err := MarshalPKIXPublicKey(&ecdsa.PublicKey{
				Curve: test.curve,
				X:     params.Gx,
				Y:     params.Gy,
			})
			require.NoError(t, err)
			key, err := ParsePKIXPublicKey(der)
			require.NoError(t, err)
			require.IsType(t, &AugmentedECDSA{}, key)
			assert.Equal(t, test.oid, key.(*AugmentedECDSA).NamedCurveOID.String())

			cert := Certificate{PublicKeyAlgorithm: ECDSA, PublicKey: key}
			data, err := json.Marshal(cert.jsonifySubjectKey())
			require.NoError(t, err)
			var output struct {
				PublicKey map[string]any `json:"ecdsa_public_key"`
			}
			require.NoError(t, json.Unmarshal(data, &output))
			assert.Equal(t, params.Name, output.PublicKey["curve"])
			assert.Equal(t, test.oid, output.PublicKey["curve_oid"])
		})
	}
}

func TestCertificateJSONOmitsUnavailableNamedCurveOID(t *testing.T) {
	curve := elliptic.P256()
	key := &ecdsa.PublicKey{Curve: curve, X: curve.Params().Gx, Y: curve.Params().Gy}
	tests := []struct {
		name string
		key  any
	}{
		{"plain", key},
		{"nil", &AugmentedECDSA{Pub: key}},
		{"empty", &AugmentedECDSA{Pub: key, NamedCurveOID: asn1.ObjectIdentifier{}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cert := Certificate{PublicKeyAlgorithm: ECDSA, PublicKey: test.key}
			data, err := json.Marshal(cert.jsonifySubjectKey())
			require.NoError(t, err)
			var output struct {
				PublicKey map[string]any `json:"ecdsa_public_key"`
			}
			require.NoError(t, json.Unmarshal(data, &output))
			assert.Equal(t, "P-256", output.PublicKey["curve"])
			assert.NotContains(t, output.PublicKey, "curve_oid")
		})
	}
}

func TestCertificateJSONRSAPSSParameters(t *testing.T) {
	certBytes, err := os.ReadFile(testdataPrefix + "dadrian.io.pem")
	require.NoError(t, err)
	block, _ := pem.Decode(certBytes)
	require.NotNil(t, block)
	parameters := func(change func(*pssParameters)) asn1.RawValue {
		var params pssParameters
		_, err := asn1.Unmarshal(rsaPSSParameters(crypto.SHA256).FullBytes, &params)
		require.NoError(t, err)
		change(&params)
		der, err := asn1.Marshal(params)
		require.NoError(t, err)
		return asn1.RawValue{FullBytes: der}
	}
	withFieldContents := func(tag int, contents []byte) asn1.RawValue {
		raw := parameters(func(params *pssParameters) {
			params.TrailerField = 2
		})
		var sequence asn1.RawValue
		_, err := asn1.Unmarshal(raw.FullBytes, &sequence)
		require.NoError(t, err)
		remaining := sequence.Bytes
		sequence.FullBytes = nil
		sequence.Bytes = nil
		for len(remaining) != 0 {
			var field asn1.RawValue
			rest, err := asn1.Unmarshal(remaining, &field)
			require.NoError(t, err)
			remaining = rest
			if field.Tag == tag {
				field.FullBytes = nil
				field.Bytes = contents
			}
			der, err := asn1.Marshal(field)
			require.NoError(t, err)
			sequence.Bytes = append(sequence.Bytes, der...)
		}
		der, err := asn1.Marshal(sequence)
		require.NoError(t, err)
		return asn1.RawValue{FullBytes: der}
	}
	hashOnly, err := asn1.Marshal(struct {
		Hash pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
	}{Hash: pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}})
	require.NoError(t, err)
	var brokenSequence asn1.RawValue
	_, err = asn1.Unmarshal(hashOnly, &brokenSequence)
	require.NoError(t, err)
	brokenSequence.FullBytes = nil
	brokenSequence.Bytes = append(brokenSequence.Bytes, 0xa2, 0x02, 0x02)
	brokenTail, err := asn1.Marshal(brokenSequence)
	require.NoError(t, err)
	saltOnly, err := asn1.Marshal(struct {
		SaltLength int `asn1:"explicit,tag:2"`
	}{SaltLength: 0})
	require.NoError(t, err)
	trailerOnly, err := asn1.Marshal(struct {
		TrailerField int `asn1:"explicit,tag:3"`
	}{TrailerField: 1})
	require.NoError(t, err)
	unknownOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65000, 8}
	tests := []struct {
		name           string
		parameters     asn1.RawValue
		algorithm      SignatureAlgorithm
		parametersJSON string
	}{
		{
			name:           "sha256",
			parameters:     rsaPSSParameters(crypto.SHA256),
			algorithm:      SHA256WithRSAPSS,
			parametersJSON: `{"hash_oid":"2.16.840.1.101.3.4.2.1","mgf_oid":"1.2.840.113549.1.1.8","mgf_hash_oid":"2.16.840.1.101.3.4.2.1","salt_length":32}`,
		},
		{
			name:           "empty-sequence-does-not-invent-defaults",
			parameters:     asn1.RawValue{FullBytes: []byte{0x30, 0x00}},
			parametersJSON: `{}`,
		},
		{
			name:           "hash-only",
			parameters:     asn1.RawValue{FullBytes: hashOnly},
			parametersJSON: `{"hash_oid":"2.16.840.1.101.3.4.2.1"}`,
		},
		{
			name:           "explicit-zero-salt",
			parameters:     asn1.RawValue{FullBytes: saltOnly},
			parametersJSON: `{"salt_length":0}`,
		},
		{
			name:           "explicit-default-valued-trailer",
			parameters:     asn1.RawValue{FullBytes: trailerOnly},
			parametersJSON: `{"trailer_field":1}`,
		},
		{
			name: "unknown-hash",
			parameters: parameters(func(params *pssParameters) {
				params.Hash.Algorithm = unknownOID
				params.MGF.Parameters.FullBytes, err = asn1.Marshal(pkix.AlgorithmIdentifier{
					Algorithm: unknownOID, Parameters: asn1.NullRawValue,
				})
				require.NoError(t, err)
			}),
			parametersJSON: `{"hash_oid":"1.3.6.1.4.1.65000.8","mgf_oid":"1.2.840.113549.1.1.8","mgf_hash_oid":"1.3.6.1.4.1.65000.8","salt_length":32}`,
		},
		{
			name: "unknown-mgf",
			parameters: parameters(func(params *pssParameters) {
				params.MGF.Algorithm = unknownOID
				params.MGF.Parameters = asn1.NullRawValue
			}),
			parametersJSON: `{"hash_oid":"2.16.840.1.101.3.4.2.1","mgf_oid":"1.3.6.1.4.1.65000.8","salt_length":32}`,
		},
		{
			name: "unrecognized-parameter-combination",
			parameters: parameters(func(params *pssParameters) {
				params.SaltLength = 0
				params.TrailerField = 2
				params.MGF.Parameters.FullBytes, err = asn1.Marshal(pkix.AlgorithmIdentifier{
					Algorithm: oidSHA384, Parameters: asn1.NullRawValue,
				})
				require.NoError(t, err)
			}),
			parametersJSON: `{"hash_oid":"2.16.840.1.101.3.4.2.1","mgf_oid":"1.2.840.113549.1.1.8","mgf_hash_oid":"2.16.840.1.101.3.4.2.2","salt_length":0,"trailer_field":2}`,
		},
		{
			name: "absent",
		},
		{
			name:       "malformed",
			parameters: asn1.RawValue{FullBytes: []byte{0x05, 0x00}},
		},
		{
			name:       "malformed-salt",
			parameters: asn1.RawValue{FullBytes: []byte{0x30, 0x04, 0xa2, 0x02, 0x05, 0x00}},
		},
		{
			name:       "unexpected-parameter-field",
			parameters: asn1.RawValue{FullBytes: []byte{0x30, 0x05, 0xa4, 0x03, 0x02, 0x01, 0x01}},
		},
		{
			name: "malformed-mgf1",
			parameters: parameters(func(params *pssParameters) {
				params.MGF.Parameters = asn1.NullRawValue
			}),
			parametersJSON: `{"hash_oid":"2.16.840.1.101.3.4.2.1","mgf_oid":"1.2.840.113549.1.1.8","salt_length":32}`,
		},
		{
			name:           "malformed-hash-keeps-other-fields",
			parameters:     withFieldContents(0, asn1.NullBytes),
			parametersJSON: `{"mgf_oid":"1.2.840.113549.1.1.8","mgf_hash_oid":"2.16.840.1.101.3.4.2.1","salt_length":32,"trailer_field":2}`,
		},
		{
			name:           "malformed-mgf-keeps-other-fields",
			parameters:     withFieldContents(1, asn1.NullBytes),
			parametersJSON: `{"hash_oid":"2.16.840.1.101.3.4.2.1","salt_length":32,"trailer_field":2}`,
		},
		{
			name:           "malformed-salt-keeps-other-fields",
			parameters:     withFieldContents(2, asn1.NullBytes),
			parametersJSON: `{"hash_oid":"2.16.840.1.101.3.4.2.1","mgf_oid":"1.2.840.113549.1.1.8","mgf_hash_oid":"2.16.840.1.101.3.4.2.1","trailer_field":2}`,
		},
		{
			name:           "malformed-trailer-keeps-other-fields",
			parameters:     withFieldContents(3, asn1.NullBytes),
			algorithm:      SHA256WithRSAPSS,
			parametersJSON: `{"hash_oid":"2.16.840.1.101.3.4.2.1","mgf_oid":"1.2.840.113549.1.1.8","mgf_hash_oid":"2.16.840.1.101.3.4.2.1","salt_length":32}`,
		},
		{
			name:           "trailing-data-in-salt-keeps-other-fields",
			parameters:     withFieldContents(2, []byte{0x02, 0x01, 0x20, 0x05, 0x00}),
			algorithm:      SHA256WithRSAPSS,
			parametersJSON: `{"hash_oid":"2.16.840.1.101.3.4.2.1","mgf_oid":"1.2.840.113549.1.1.8","mgf_hash_oid":"2.16.840.1.101.3.4.2.1","trailer_field":2}`,
		},
		{
			name:           "broken-field-boundary-keeps-earlier-fields",
			parameters:     asn1.RawValue{FullBytes: brokenTail},
			parametersJSON: `{"hash_oid":"2.16.840.1.101.3.4.2.1"}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var wire certificate
			_, err := asn1.Unmarshal(block.Bytes, &wire)
			require.NoError(t, err)
			wire.Raw = nil
			wire.TBSCertificate.Raw = nil
			wire.TBSCertificate.SignatureAlgorithm = pkix.AlgorithmIdentifier{
				Algorithm: oidSignatureRSAPSS, Parameters: test.parameters,
			}
			wire.SignatureAlgorithm = wire.TBSCertificate.SignatureAlgorithm
			der, err := asn1.Marshal(wire)
			require.NoError(t, err)
			cert, err := ParseCertificate(der)
			require.NoError(t, err)
			assert.Equal(t, test.algorithm, cert.SignatureAlgorithm)
			assert.Equal(t, test.parameters.FullBytes, cert.SignatureAlgorithmParameters.FullBytes)

			data, err := json.Marshal(cert)
			require.NoError(t, err)
			type algorithmJSON struct {
				OID        string          `json:"oid"`
				Parameters json.RawMessage `json:"rsa_pss_parameters"`
			}
			var output struct {
				Algorithm algorithmJSON `json:"signature_algorithm"`
				Signature struct {
					Algorithm algorithmJSON `json:"signature_algorithm"`
				} `json:"signature"`
			}
			require.NoError(t, json.Unmarshal(data, &output))
			assert.Equal(t, "1.2.840.113549.1.1.10", output.Algorithm.OID)
			assert.Equal(t, output.Algorithm, output.Signature.Algorithm)
			if test.parametersJSON == "" {
				assert.Empty(t, output.Algorithm.Parameters)
			} else {
				assert.JSONEq(t, test.parametersJSON, string(output.Algorithm.Parameters))
			}
		})
	}
}

func TestKeyUsageJSON(t *testing.T) {
	tests := []struct {
		k                       KeyUsage
		expectDigitalSignature  bool
		expectContentCommitment bool
		expectKeyEncipherment   bool
		expectDataEncipherment  bool
		expectKeyAgreement      bool
		expectCertificateSign   bool
		expectCrlSign           bool
		expectEncipherOnly      bool
		expectDecipherOnly      bool
	}{
		{
			k:                      KeyUsageDigitalSignature,
			expectDigitalSignature: true,
		},
		{
			k:                     KeyUsageCertSign + KeyUsageCRLSign,
			expectCertificateSign: true,
			expectCrlSign:         true,
		},
		{
			k:                  KeyUsageEncipherOnly,
			expectEncipherOnly: true,
		},
		{
			k:                  KeyUsageDecipherOnly,
			expectDecipherOnly: true,
		},
		{
			k:                  KeyUsageKeyAgreement,
			expectKeyAgreement: true,
		},
	}
	for i, test := range tests {
		j, _ := json.Marshal(test.k)
		jsonString := string(j)
		if test.expectDigitalSignature {
			if !strings.Contains(jsonString, `"digital_signature":true`) {
				t.Errorf("%d: flags set improperly", i)
				continue
			}
		}
		if test.expectContentCommitment {
			if !strings.Contains(jsonString, `"content_commitment":true`) {
				t.Errorf("%d: flags set improperly", i)
				continue
			}
		}
		if test.expectKeyEncipherment {
			if !strings.Contains(jsonString, `"key_encipherment":true`) {
				t.Errorf("%d: flags set improperly", i)
				continue
			}
		}
		if test.expectDataEncipherment {
			if !strings.Contains(jsonString, `"data_encipherment":true`) {
				t.Errorf("%d: flags set improperly", i)
				continue
			}
		}
		if test.expectKeyAgreement {
			if !strings.Contains(jsonString, `"key_agreement":true`) {
				t.Errorf("%d: flags set improperly", i)
				continue
			}
		}
		if test.expectCertificateSign {
			if !strings.Contains(jsonString, `"certificate_sign":true`) {
				t.Errorf("%d: flags set improperly", i)
				continue
			}
		}
		if test.expectCrlSign {
			if !strings.Contains(jsonString, `"crl_sign":true`) {
				t.Errorf("%d: flags set improperly", i)
				continue
			}
		}
		if test.expectEncipherOnly {
			if !strings.Contains(jsonString, `"encipher_only":true`) {
				t.Errorf("%d: flags set improperly", i)
				continue
			}
		}
		if test.expectDecipherOnly {
			if !strings.Contains(jsonString, `"decipher_only":true`) {
				t.Errorf("%d: flags set improperly", i)
				continue
			}
		}
		var backToKeyUsage KeyUsage
		err := json.Unmarshal(j, &backToKeyUsage)
		if err != nil {
			t.Errorf("%d: %s", i, err.Error())
		}
		if backToKeyUsage != test.k {
			t.Errorf("%d: Unmarshal did not preserve value", i)
		}
	}
}

func TestSignatureAlgorithmJSON(t *testing.T) {
	algs := []SignatureAlgorithm{UnknownSignatureAlgorithm, MD2WithRSA, MD5WithRSA, SHA1WithRSA, SHA256WithRSA, SHA384WithRSA, SHA512WithRSA, DSAWithSHA1, DSAWithSHA256, ECDSAWithSHA1, ECDSAWithSHA256, ECDSAWithSHA384, ECDSAWithSHA512, SHA256WithRSAPSS, SHA384WithRSAPSS, SHA512WithRSAPSS, MLDSA44Sig, MLDSA65Sig, MLDSA87Sig}
	for i, alg := range algs {
		j, err := json.Marshal(&alg)
		if err != nil {
			t.Errorf("%d: %s", i, err.Error())
		}
		var backToAlg SignatureAlgorithm
		err = json.Unmarshal(j, &backToAlg)
		if alg == UnknownSignatureAlgorithm {
			if err == nil {
				t.Errorf("%d: Should fail on unrecognized algorithm", i)
			}
		} else {
			if err != nil {
				t.Errorf("%d: %s", i, err.Error())
			}
			if strings.Compare(backToAlg.String(), alg.String()) != 0 {
				t.Errorf("%d: Unmarshal did not preserve value", i)
			}
		}
	}
}

func TestPublicKeyAlgorithmJSON(t *testing.T) {
	algs := []PublicKeyAlgorithm{UnknownPublicKeyAlgorithm, RSA, DSA, ECDSA, MLDSA44, MLDSA65, MLDSA87}
	for i, alg := range algs {
		j, err := json.Marshal(&alg)
		if err != nil {
			t.Errorf("%d: %s", i, err.Error())
		}
		var backToAlg PublicKeyAlgorithm
		err = json.Unmarshal(j, &backToAlg)
		if err != nil {
			t.Errorf("%d: %s", i, err.Error())
		}
		if backToAlg != alg {
			t.Errorf("%d: Unmarshal did not preserve value", i)
		}
	}
}

func TestValidityJSON(t *testing.T) {
	preEpoch, err := time.Parse("20060102150405", "19040824000000")
	if err != nil {
		t.Error(err)
	}
	tests := []validity{
		{
			NotBefore: time.Unix(1400000000, 0),
			NotAfter:  time.Unix(1500000000, 0),
		},
		{
			NotBefore: time.Unix(1000000000, 0),
			NotAfter:  time.Unix(1700000000, 0),
		},
		{
			NotBefore: preEpoch,
			NotAfter:  preEpoch,
		},
		{
			NotBefore: kMinTime,
			NotAfter:  kMaxTime,
		},
		{
			NotBefore: kMaxTime,
			NotAfter:  kMinTime,
		},
	}
	for i, v := range tests {
		j, err := json.Marshal(&v)
		if err != nil {
			t.Errorf("%d: %s", i, err.Error())
		}
		var backToValidity validity
		err = json.Unmarshal(j, &backToValidity)
		if err != nil {
			t.Errorf("%d: %s", i, err.Error())
		}
		if !(backToValidity.NotAfter.Equal(v.NotAfter) && backToValidity.NotBefore.Equal(v.NotBefore)) {
			t.Errorf("%d: Unmarshal did not preserve value", i)
		}
	}
}

func TestGeneralSubTreeIPJSON(t *testing.T) {
	tests := []GeneralSubtreeIP{
		{
			Data: net.IPNet{
				IP:   net.IPv4(192, 168, 1, 1),
				Mask: net.CIDRMask(16, 32),
			},
		},
		{
			Data: net.IPNet{
				IP:   net.IPv4(127, 1, 1, 1),
				Mask: net.CIDRMask(24, 32),
			},
		},
	}
	for i, tree := range tests {
		j, err := json.Marshal(&tree)
		if err != nil {
			t.Errorf("%d: %s", i, err.Error())
		}
		var backToGeneralSubtreeIP GeneralSubtreeIP
		err = json.Unmarshal(j, &backToGeneralSubtreeIP)
		if err != nil {
			t.Errorf("%d: %s", i, err.Error())
		}
		if strings.Compare(backToGeneralSubtreeIP.Data.String(), tree.Data.String()) != 0 {
			t.Errorf("%d: Unmarshal did not preserve value", i)
		}
	}
}

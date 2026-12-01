using Certes;
using Certes.Acme;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using WebAppSSLManager.Models;

namespace WebAppSSLManager
{
    public static class CertificatesHelper
    {
        private static ILogger _logger;
        private static string _hostname;
        private static string _hostnameFriendly;
        private static string _basedomain;

        private static string _pfxFileName;
        private static string _pemFileName;

        private static AcmeContext _acme;

        private static CsrInfo _certinfo;

        public static async Task InitAsync(ILogger logger, CertificateMode certificateMode)
        {
            _logger = logger;

            _logger.LogInformation($"Initializing LetsEncrypt bits");

            //ACCOUNT
            _logger.LogInformation("    Creating or Retrieving account");

            var accountKeyFileName = Constants.AccountKeyFileName;
            if (Settings.UseStaging)
                accountKeyFileName = $"staging{accountKeyFileName}";

            IAccountContext account;

            if (await AzureHelper.CheckIfFileExistsBlobStorageAsync(accountKeyFileName))
            {
                _logger.LogInformation("        Retrieving existing account");

                // Load the saved account key
                var pemKey = await AzureHelper.ReadFileFromBlobStorageToStringAsync(accountKeyFileName);
                var accountKey = KeyFactory.FromPem(pemKey);
                _acme = new AcmeContext(certificateMode == CertificateMode.Production ? WellKnownServers.LetsEncryptV2 : WellKnownServers.LetsEncryptStagingV2, accountKey);
                account = await _acme.Account();
            }
            else
            {
                _logger.LogInformation("        Creating new account");
                _acme = new AcmeContext(certificateMode == CertificateMode.Production ? WellKnownServers.LetsEncryptV2 : WellKnownServers.LetsEncryptStagingV2);
                account = await _acme.NewAccount(Settings.CertificateOwnerEmail, true);

                // Save the account key for later use
                var pemKey = _acme.AccountKey.ToPem();
                await AzureHelper.SaveFileToBlobStorageAsync(accountKeyFileName, pemKey);
            }

            _logger.LogInformation($"    Account set - { account.Location }");
            _logger.LogInformation(Environment.NewLine);

            _logger.LogInformation("Loading Certificate Info for Issuance");
            _certinfo = await BuildCertificaeInfoAsync();
            _logger.LogInformation("    Certificate Info loaded");
            _logger.LogInformation(Environment.NewLine);
        }

        private static async Task<CsrInfo> BuildCertificaeInfoAsync()
        {
            try
            {
                var certInfoStr = await AzureHelper.ReadFileFromBlobStorageToStringAsync(Constants.CertInfoFileName);
                var certInfo = JsonConvert.DeserializeObject<CsrInfo>(certInfoStr);
                return certInfo;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error while building/deserializing Certificte Info file. Cannot proceed.");
                await MailHelper.SendEmailForErrorAsync(ex, "Error while building/deserializing Certificte Info file. Cannot proceed.");
                throw;
            }
        }

        public static void InitAppProperty(AppProperty appProperty)
        {
            _hostname = appProperty.Hostname;
            _hostnameFriendly = appProperty.HostnameFriendly;
            _basedomain = appProperty.BaseDomain;

            _pfxFileName = appProperty.PfxFileName;
            _pemFileName = appProperty.PemFileName;
        }

        public static async Task<bool> GetCertificateAsync()
        {
            //ORDER
            //Place a certificate order (DNS validation is required for wildcard certificates, For non-wildcard certificate, HTTP challenge is also available. We use DNS)
            _logger.LogInformation($"Creating the order for {_hostname}");

            var order = await _acme.NewOrder(new[] { _hostname });

            _logger.LogInformation($"   Order for {_hostname} created");
            _logger.LogInformation(Environment.NewLine);

            _logger.LogInformation($"Authorizing order for {_hostname}");

            // Let's Encrypt occasionally answers "No order for ID" when the order is read back
            // immediately after creation (read-after-write lag). Retry a few times before giving up.
            var authz = (await RetryAsync(() => order.Authorizations(), "loading order authorizations")).First();
            var authzResource = await authz.Resource();
            var dnsChallenge = await authz.Dns();
            var dnsTxt = _acme.AccountKey.DnsTxt(dnsChallenge.Token);

            var recordFullName = $"_acme-challenge.{_hostnameFriendly}";

            _logger.LogInformation($"   DNS authorization process initiated");
            _logger.LogInformation($"       To handle this Challenge, creating a DNS record with these details:");
            _logger.LogInformation($"           DNS Record Name.....: {recordFullName}");
            _logger.LogInformation($"           DNS Record Type.....: TXT");
            _logger.LogInformation($"           DNS Record Value....: {dnsTxt}");

            var recordName = recordFullName.Replace($".{_basedomain}", "");

            Certes.Acme.Resource.ChallengeStatus? challengeStatus = null;

            if (authzResource.Status == Certes.Acme.Resource.AuthorizationStatus.Valid)
            {
                // Let's Encrypt reuses a recently validated authorization for the same account/hostname.
                // Posting to its challenge again fails with "authorization must be pending", so skip straight
                // to issuing the certificate.
                _logger.LogInformation($"   Authorization for {_hostname} is already valid (reused) - skipping DNS challenge");
                challengeStatus = Certes.Acme.Resource.ChallengeStatus.Valid;
            }
            else
            {
                await AzureHelper.RemoveDNSVerificationTXTRecord(recordName); //to be sure we start clean
                await AzureHelper.CreateDNSVerificationTXTRecord(recordName, dnsTxt);

                // Validating immediately after creating the TXT record races Azure DNS propagation: Let's
                // Encrypt can check before the record is live, which fails the challenge and flips the
                // authorization out of "pending" - so every retry after that first failure errors with
                // "authorization must be pending" instead of actually retrying. Give DNS time to propagate first.
                _logger.LogInformation($"   Waiting {Settings.WaitTimeBeforeValidate.TotalSeconds}s for DNS propagation before validating...");
                await Task.Delay(Settings.WaitTimeBeforeValidate);

                _logger.LogInformation($"   Validating DNS authorization challenge. Can take up to 90 seconds...");
                // Trigger validation once, then poll the challenge resource. Calling Validate() repeatedly
                // fails with "authorization must be pending" once the authorization leaves the pending state.
                var validatedChallege = await dnsChallenge.Validate();
                var waitUntil = DateTime.Now.AddSeconds(90);

                while ((validatedChallege.Status == Certes.Acme.Resource.ChallengeStatus.Pending
                        || validatedChallege.Status == Certes.Acme.Resource.ChallengeStatus.Processing)
                       && DateTime.Now < waitUntil)
                {
                    await Task.Delay(2 * 1000);
                    validatedChallege = await dnsChallenge.Resource();
                }

                challengeStatus = validatedChallege.Status;
                if (challengeStatus != Certes.Acme.Resource.ChallengeStatus.Valid)
                    _logger.LogError($"   DNS challenge ended with status {challengeStatus}: {validatedChallege.Error?.Detail}");
            }

            if (challengeStatus == Certes.Acme.Resource.ChallengeStatus.Valid)
            {
                _logger.LogInformation($"   DNS authorization challenge successfully completed");
                _logger.LogInformation(Environment.NewLine);
                _logger.LogInformation($"Retrieving Certificate");

                _logger.LogInformation($"   Downloading the certificate");
                var privateKey = KeyFactory.NewKey(KeyAlgorithm.ES256);

                _certinfo.CommonName = _hostname;
                var cert = await RetryAsync(() => order.Generate(_certinfo, privateKey), "finalizing order");

                _logger.LogInformation($"   Exporting full chain certification");
                var certPem = cert.ToPem();
                await AzureHelper.SaveFileToBlobStorageAsync(_pemFileName, certPem);

                _logger.LogInformation($"   Exporting PFX");
                var pfxBuilder = cert.ToPfx(privateKey);
                var pfxBytes = pfxBuilder.Build(_hostname, Settings.CertificatePassword);
                await AzureHelper.SaveFileToBlobStorageAsync(_pfxFileName, pfxBytes);

                _logger.LogInformation(Environment.NewLine);
                _logger.LogInformation($"Finalizing");
                await AzureHelper.RemoveDNSVerificationTXTRecord(recordName);
            }
            else
            {
                _logger.LogError("AUTHORIZAION PROCESS INVALID");
                await AzureHelper.RemoveDNSVerificationTXTRecord(recordName);
                return false;
            }

            return true;
        }

        private static async Task<T> RetryAsync<T>(Func<Task<T>> action, string description, int attempts = 5)
        {
            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    return await action();
                }
                catch (AcmeRequestException ex) when (attempt < attempts && IsTransient(ex))
                {
                    var delay = TimeSpan.FromSeconds(3 * attempt);
                    _logger.LogWarning($"   Transient ACME error while {description} (attempt {attempt}/{attempts}): {ex.Message}. Retrying in {delay.TotalSeconds}s");
                    await Task.Delay(delay);
                }
            }
        }

        private static bool IsTransient(AcmeRequestException ex)
        {
            var msg = ex.Message ?? string.Empty;
            return msg.Contains("No order for ID")
                || msg.Contains("No authorization for ID")
                || msg.Contains("badNonce")
                || msg.Contains("serverInternal");
        }
    }
}

           var SettingsRequest = new HttpRequestMessage(HttpMethod.Get, this._authSettings.Value.Authority);
            
            // consider to use clientFactory here. 
            var client = new HttpClient();

            var SettingsResponse = await client.SendAsync(SettingsRequest);
            var settingsResponseContent = await SettingsResponse.Content.ReadAsStringAsync();
            if (SettingsResponse.IsSuccessStatusCode)
            {
                var settingsList = JObject.Parse(settingsResponseContent);
                string tokenEndPoint = settingsList.Value<string>("token_endpoint");
                string jwks_uri = settingsList.Value<string>("jwks_uri");

                string clientSecret = Convert.ToBase64String(Encoding.UTF8.GetBytes(this._authSettings.Value.BankIDClient+":"+this._authSettings.Value.BankIDSecret));
               
                var parameters = new List<KeyValuePair<string, string>>();
                parameters.Add(new KeyValuePair<string, string>("grant_type", "authorization_code"));
                parameters.Add(new KeyValuePair<string, string>("code", code));
                parameters.Add(new KeyValuePair<string, string>("redirect_uri", this._authSettings.Value.RedirectUrl));


                var tokenRequest = new HttpRequestMessage(HttpMethod.Post, tokenEndPoint) { Content = new FormUrlEncodedContent(parameters) };
                tokenRequest.Headers.Add("Authorization", "Basic " + clientSecret);

                var tokenResponse = await client.SendAsync(tokenRequest);
                var tokenResponseContent = await tokenResponse.Content.ReadAsStringAsync();

                if(tokenResponse.IsSuccessStatusCode)
                {
                    var idToken = JObject.Parse(tokenResponseContent).Value<string>("id_token");

                    var keyRequest = new HttpRequestMessage(HttpMethod.Get, jwks_uri);
                    var keyResponse = await client.SendAsync(keyRequest);
                    var keyContent = await keyResponse.Content.ReadAsStringAsync();
                    var jwks = new JsonWebKeySet(keyContent);
                    var validationParameters = new TokenValidationParameters
                    {
                        IssuerSigningKey = jwks.Keys.FirstOrDefault(),
                        ValidateAudience = false,
                        ValidIssuer = settingsList.Value<string>("issuer"),
                       
                    };

                    if(ValidateToken(idToken, validationParameters))
                    {
                        var handler = new JwtSecurityTokenHandler();
                        var claims = handler.ReadJwtToken(idToken).Claims;
                        return claims;

                    }
                    else
                    {
                        throw new BankIdException("invalid token");
                    }
                   
                    
                }
                else
                {
                    throw new BankIdException(tokenResponseContent);
                }

            }
            else
            {
                throw new BankIdException(settingsResponseContent);
            }
``

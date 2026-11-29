# What is TrustedSender?
TrustedSender replaces traditional subscription management practices with a governance program that is better integrated with automated business processes.


## TrustedSender Repository File Structure
```
/TrustedSender
    README.md
    /artifacts
        /forms
            trustedsender-registration.html
                - aka "Trusted Sender Preferences"
                -> related to trustedsender-preferences-api.yaml
                -> Static webpage that explains the TrustedSender Program and registers them via a web form if desired
            unsubscribe.html 
		- website footer link serving a static page explaining unsubscribe options for ANYONE.

        /landing_pages
            trusted-sender.html
                - Landing page for TrustedSenders who getting oriented and want to learn more.
            untrusted-sender.html
                - Landing page for UnTrustedSenders who chose NOT to register as a TrustedSender.
            sponsored-sender.html
                - Landing page for new Senders who were invited by a TrustedSender.
            visiting-sender.html
                - Landing page for new Senders who know nothing about the TrustedSender Governance program.

        /templates
			TrustedSender_Decision-Factors_Template.html 
				- explains how automated decisions are made about Senders.
			trustedsender_request_response_template.html
				- sent to UnTrustedSenders at yo-ai.ai 
			sender_email_analysis_template.html
				- transparent disclosure of why a message was quarantined, triggered on quarantine, via Lambda

    /code
		/data_dictionary
			Template_Placeholder_DataDictionary.md
                - This data dictionary maintains placeholders for Dynamic Email Templates

    	/EmailAnalysis
            mbox_sender_analysis.py
                - Parses exported mbox files and builds a sender_report.csv,
			  	  used as decision-factors for selecting which Senders to invite.
            sender_org_inference.py
				- Uses a sender_report.csv from mbox_sender_analysis.py to produce a
			  	  suggested organization name and an "is this domain the actual
			  	  organization, or just an intermediary/ESP relaying on their behalf"
			  	  guess for each sender. Every row is a SUGGESTION with a
			  	  confidence flag, not a final answer.
			WorkMailForwarder_lambda.py
				  - Pulls the raw MIME message from WorkMail
				  - Parses subject, sender, and body
				  - Sends a new email to [YOUR DESIGNATED ENDPOINT]
				  - Preserves HTML formatting

    	/MailboxMigration
			eml_dir_to_mbox.py
				- Converts a directory of individual .eml files into a single mbox file
			imap_to_mbox.py
				- Cross-platform (Windows/Mac/Linux) IMAP export to mbox

		/Administration

		/AI
				analyze_sentiment.py
     			detect_intent.py
     			extract_topics.py
      			keyword_spotting.py
      			transcribe_call.py

		/SMS
      			delete_sms_message.py
      			get_sms_messages.py
     			send_sms_message.py
      			subscribe_sms_events.py
      			unsubscribe_sms_events.py

		/Telephony
          		place_voice_call.py
        		update_caller_blocking.py
				delete_call_log.py
   				get_call_logs.py

    	/TrustedSenderPreferences
			/API
				trustedsender_preferences_api.yaml
					- my API that wraps: 
			  			Email, Forms, Voice, SMS, AI, Administration.
			/AccessControls
				tool_registry.py  
					- which tools and configurations agents can use

		/Monitoring

		/Registration
			unsubscribe_lambda.py
				- TrustedSender action Lambda for API Gateway routes.

		/Configuration
			trusted-sender.env.txt (stub)
   			update_message_store_configuration.py

	/ImplementationGuides
		RingCentral
		Twilio
		Zoom Phone
		Amazon Connect
		Teams Phone
		Google Phone
		AWS
		Google Compute Cloud
		Google Workspace


```

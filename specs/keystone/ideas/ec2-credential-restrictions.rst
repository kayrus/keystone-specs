..
 This work is licensed under a Creative Commons Attribution 3.0 Unported
 License.

 http://creativecommons.org/licenses/by/3.0/legalcode

=============================================================
Restrictions for EC2 credentials: expiry, roles, access rules
=============================================================

`bug #1971691 <https://bugs.launchpad.net/keystone/+bug/1971691>`_

EC2 credentials are the only way to authenticate S3 and EC2 style signed
requests against keystone (``/v3/ec2tokens``, ``/v3/s3tokens``), which makes
them the credential of choice for Swift and Ceph RGW S3 emulation. Unlike
application credentials they cannot be limited in any way: an EC2 credential
never expires and the token it yields carries every role the user holds on
the project. This spec proposes to give EC2 credentials the restriction
features application credentials already have -- an expiration date, a
subset of roles and access rules -- as optional attributes, without changing
the behaviour of existing EC2 credentials or existing API clients.

Problem Description
===================

A leaked EC2 credential is as powerful as the owner's password for every
service that accepts the token it yields, for as long as nobody notices:

* EC2 credentials have no expiration date.

* The token issued from an EC2 credential carries all roles the user has on
  the project, so a credential meant for read-only S3 access to one container
  also allows, for example, deleting servers.

* There is no way to limit the API calls the token may be used for, which is
  what application credential access rules provide.

Application credentials solve these problems for password-style
authentication, but they cannot be used for signed requests: keystone stores
only a one-way hash of the application credential secret, while verifying an
AWS SigV2/SigV4 signature requires keystone to compute an HMAC with the
plaintext secret. EC2 credentials, on the other hand, are stored encrypted
with the credential Fernet keys, so keystone can verify signatures with them.
The missing piece is restrictions on the EC2 credential itself.

Example use cases:

* A CI job gets an S3 key that expires at the end of the week.

* A backup tool gets an S3 key whose token carries only a dedicated
  ``objectstore_backup`` role instead of ``member``.

* A key that services aware of access rules only accept for
  ``GET /v1/AUTH_*/backups/**`` on the ``object-store`` service.

Proposed Change
===============

New optional attributes of EC2 credentials
------------------------------------------

EC2 credentials gain the following optional, immutable attributes, with the
same semantics as their application credential counterparts:

``name`` / ``description``
  Free-form strings to make credentials identifiable. ``name`` is not
  required to be unique.

``expires_at``
  ISO 8601 timestamp. After it passes, the credential can no longer be used to
  obtain a token. ``null`` (the default) means the credential never expires.

``roles``
  A list of roles (by ``id`` or ``name``) the token is limited to. Every role
  must be effectively assigned to the credential owner on the credential's
  project at creation time. ``null`` (the default) means "whatever roles the
  user has on the project at authentication time", i.e. today's behaviour.

``access_rules``
  A list of access rules (``service``, ``path``, ``method``, or ``id`` of an
  existing access rule of the user), stored in the existing ``access_rule``
  table shared with application credentials. ``null`` (the default) means no
  access rules.

Each attribute is independent: specifying only ``expires_at`` yields a
credential that expires but still carries all of the user's current roles.
Omitting all of them yields exactly the EC2 credential we have today. There is
no ``unrestricted`` attribute: tokens issued from EC2 credentials are already
rejected by keystone's own API, which is stricter than an application
credential with ``unrestricted: false`` and stays as is.

The attributes can only be set at creation time. ``PATCH
/v3/credentials/{credential_id}`` rejects them with ``400 Bad Request``, so a
restricted credential cannot be turned into a less restricted one. To change
restrictions, a user creates a new credential and deletes the old one.

Throughout this document a credential with at least one of ``expires_at``,
``roles`` or ``access_rules`` set is called a *restricted* EC2 credential.

API changes
-----------

``POST /v3/users/{user_id}/credentials/OS-EC2`` accepts the new attributes
next to the existing ``tenant_id``:

.. code-block:: json

    {
        "tenant_id": "f8d450e9cb7b4f1cbf664401d5bf1d29",
        "name": "backup-job",
        "description": "Nightly backups",
        "expires_at": "2027-06-30T00:00:00Z",
        "roles": [{"name": "objectstore_backup"}],
        "access_rules": [
            {
                "service": "object-store",
                "method": "GET",
                "path": "/v1/AUTH_*/backups/**"
            }
        ]
    }

``POST /v3/credentials`` accepts the same attributes as top-level members of
the ``credential`` object when ``type`` is ``ec2``.

``POST /v3/credentials`` has always accepted arbitrary additional attributes
and stored them, unvalidated, in the ``extra`` column. Clients may therefore
already have credentials with, for example, a free-form ``roles`` or
``expires_at`` attribute. To stay compatible:

* For types other than ``ec2``, these attributes keep their legacy free-form
  meaning: they are stored in ``extra`` and returned as before.

* For existing ``ec2`` credentials, legacy ``roles`` and ``expires_at``
  values in ``extra`` are never interpreted as restrictions (they were never
  validated) and are no longer returned. Legacy ``name`` and ``description``
  values are still returned while the new columns are empty.

All responses that return an EC2 credential (create, list and show, on both
APIs) include the new attributes, ``null`` when unset:

.. code-block:: json

    {
        "credential": {
            "access": "1f0a6c3c0e7a4f0e8a0c1b8d2b3c4d5e",
            "secret": "9b0c4e7d6a5f4c3b2a1908f7e6d5c4b3",
            "tenant_id": "f8d450e9cb7b4f1cbf664401d5bf1d29",
            "user_id": "0c4cac95c039441d9b8bb509fe836110",
            "trust_id": null,
            "name": "backup-job",
            "description": "Nightly backups",
            "expires_at": "2027-06-30T00:00:00.000000",
            "roles": [
                {"id": "a66c3a324bc24c0da7259faa03f2704d",
                 "name": "objectstore_backup",
                 "domain_id": null}
            ],
            "access_rules": [
                {"id": "9416a34e7f3b45ecb029063d8a239463",
                 "service": "object-store",
                 "method": "GET",
                 "path": "/v1/AUTH_*/backups/**"}
            ],
            "links": {"self": "..."}
        }
    }

Consumers that cache EC2 secrets to verify signatures locally need no change.
Ceph RGW, for example, caches the secret together with the token returned by
``/v3/s3tokens`` and evicts the entry when that token expires (or after
``rgw_keystone_token_cache_ttl``). On every request, cached or not, it checks
the token's expiry and matches the token's roles against its own
``rgw_keystone_accepted_roles`` (and admin/reader role lists). Since the token
carries the restricted roles and never outlives the credential (see
`Authentication (/v3/ec2tokens, /v3/s3tokens)`_), these existing checks apply
the credential's restrictions as well. A restricted credential therefore has
to keep at least one role that RGW accepts; for the ``objectstore_backup``
example above, the operator has to add that role to
``rgw_keystone_accepted_roles``.

The secret stays readable through GET and list, as today. Hiding it after
creation, like application credentials do, would break consumers that rely
on reading it back (Ceph RGW caching again) and is left to a separate
proposal.

Authentication (``/v3/ec2tokens``, ``/v3/s3tokens``)
-----------------------------------------------------

The request format does not change. After the signature and timestamp checks
pass, keystone additionally does the following:

#. If ``expires_at`` is set and has passed, reject with
   ``401 Unauthorized``.

#. Compute the token roles: if ``roles`` is set, it is the intersection of
   the credential's roles and the roles effectively assigned to the user on
   the project at that moment. If the intersection is empty, reject with
   ``401 Unauthorized``. Roles that the user lost since the credential was
   created are silently dropped; the credential itself is not deleted (unlike
   application credentials, which are deleted on role unassignment). If
   ``roles`` is ``null``, the user's current roles are used, as today.

#. Issue the token with a reference to the EC2 credential (see below) and an
   expiry of ``min(now + [token] expiration, expires_at)``, so a token never
   outlives its credential.

The reference is included for every EC2 credential, restricted or not, so
that deleting any EC2 credential invalidates the tokens issued from it, as
deleting an application credential does today. For credentials without
restrictions the resulting token is otherwise the same as today (same user,
project, roles and expiry); clients do not see the token format.

The exception are leftover EC2 credentials whose blob is bound to a trust,
an application credential or an OAuth1 access token. Keystone recorded that
binding when an EC2 credential was created with such a delegated token;
creating credentials with delegated tokens is no longer allowed, so no new
ones can appear, but existing rows remain. Their tokens keep using the
existing trust, application credential and OAuth1 payloads, which carry that
delegation. The new attributes are never set on them.

The ``ec2credential`` marker auth method is kept: tokens issued from any EC2
credential carry ``"methods": ["ec2credential"]``, keeping the existing guards
against delegated-token abuse (rescoping, creating credentials, trusts and
application credentials, and the ban on using such tokens against keystone's
API).

Token format
------------

Tokens issued from EC2 credentials must be re-validated against the
credential, because services validate the ``/v3/ec2tokens`` token later and
must see the reduced roles, the access rules, and an error if the credential
has been deleted. This needs a new token payload:

* Fernet: a new ``EC2CredentialScopedPayload`` (version 11) carrying user ID,
  methods, project ID, expiry, audit IDs and the EC2 credential ID. EC2
  credential IDs are the hex encoded SHA-256 of the access key, so the ID is
  packed as 32 raw bytes rather than as a string.

* JWS: a new ``openstack_ec2_credential_id`` claim.

The token model gains an ``ec2_credential_id`` attribute. At validation time
keystone loads the credential and fails validation if it no longer exists,
has expired, or no longer belongs to the token's user and project. This check
runs on every validation, outside of the token validation cache, so a cached
token cannot survive the deletion of its credential. Token roles are
recomputed as described above.

Tokens issued by a keystone release without this feature carry no reference
and stay valid until they expire (``[token] expiration``); every token issued
after the upgrade uses the new payload, so no migration is needed.

The rendered token gets a new ``ec2_credential`` section, analogous to the
``application_credential`` one:

.. code-block:: json

    {
        "token": {
            "methods": ["ec2credential"],
            "ec2_credential": {
                "id": "<hex SHA-256 of the access key>",
                "name": "backup-job",
                "access_rules": [
                    {"id": "9416a34e7f3b45ecb029063d8a239463",
                     "service": "object-store",
                     "method": "GET",
                     "path": "/v1/AUTH_*/backups/**"}
                ]
            },
            "roles": [
                {"id": "a66c3a324bc24c0da7259faa03f2704d",
                 "name": "objectstore_backup"}
            ],
            "expires_at": "2027-06-30T00:00:00.000000Z",
            "project": {"...": "..."},
            "user": {"...": "..."}
        }
    }

A different section name is used on purpose: the token was not issued from
an application credential, and code that reads ``application_credential``
(for example to look up the application credential by ID) must not be
misled.

Access rules
------------

As for application credentials, keystone stores access rules and returns them
in the token, and each service enforces them; for most services that happens
in keystonemiddleware's ``auth_token``. keystonemiddleware needs a change to
also enforce rules found in the ``ec2_credential`` section.

Old keystonemiddleware releases announce access rule support with the
``OpenStack-Identity-Access-Rules: 1.0`` header but would ignore the new
section, silently skipping enforcement. To fail closed, keystonemiddleware
announces version ``1.1`` once it understands ``ec2_credential``, and keystone
refuses to validate a token from an EC2 credential with access rules for a
caller that announces less than ``1.1`` (the same check keystone already does
for application credentials and version ``1.0``).

``/v3/s3tokens`` returns the token body but no token ID, and consumers such as
Swift's ``s3token`` middleware do not go through ``auth_token``. They need to
enforce access rules on their own, as they would for application credentials.
This spec does not change them.

Data model
----------

Expand-only migration:

* ``credential`` table: new nullable columns ``name`` (``String(255)``),
  ``description`` (``Text``) and ``expires_at`` (``DateTimeInt``, as used by
  ``application_credential``).

* New ``credential_role`` table (``credential_id`` foreign key to
  ``credential.id`` with ``ON DELETE CASCADE``, ``role_id``), mirroring
  ``application_credential_role``. As there, ``role_id`` has no foreign key
  because roles may live in a different backend.

* New ``credential_access_rule`` table (``credential_id``, ``access_rule_id``
  foreign key to ``access_rule.id``), mirroring
  ``application_credential_access_rule``.

Keeping restrictions in real columns rather than inside the encrypted blob
lets keystone clean up and query them (role deletion, access rule in-use
checks) without decrypting every credential, and keeps them out of reach of
users who can rewrite the blob with ``PATCH /v3/credentials``.

Related lifecycle changes:

* Deleting a role removes its ``credential_role`` rows (the token role
  computation would ignore them anyway).

* ``DELETE /v3/users/{user_id}/access_rules/{access_rule_id}`` keeps
  rejecting rules that are still in use, now also counting EC2 credentials.

* User and project deletion already delete their credentials; the new rows
  go with them through ``ON DELETE CASCADE``.

Alternatives
------------

Use application credentials as the source of the EC2/S3 secret
  This was the original idea in the bug. Keystone stores application
  credential secrets only as a salted one-way hash, which cannot be used to
  verify an HMAC signature. It would only work for application credentials
  created after keystone starts storing a reversible copy of the secret,
  and it mixes two credential types with different lifecycles.

Use the stored application credential hash as the signing key
  The client would recompute the salted hash locally and sign with it. This
  turns the database column into a credential that works like a plaintext
  password ("pass the hash"): anyone who can read the database can forge
  requests for every application credential, while today a database dump
  alone does not reveal usable EC2 secrets (they are encrypted with keys
  kept on the keystone nodes). It also requires an API to expose the salt
  and clients that replicate keystone's hashing exactly.

Link EC2 credentials to application credentials
  Keystone used to record ``app_cred_id`` in the blob of an EC2 credential
  created with an application credential token, and tokens issued from such
  an EC2 credential were limited to the application credential's roles.
  Getting a restricted S3 key that way takes four steps and two entities:
  authenticate, create an application credential, authenticate with it,
  create the EC2 credential. Deleting the application credential leaves a
  stale EC2 credential behind that the user has to find and delete as well.
  Creating credentials with delegated tokens is also no longer allowed.
  Restrictions on the EC2 credential itself take a single API call and a
  single entity, with no dependency to keep in sync.

Make the application credential defaults the EC2 defaults
  Applying a role snapshot to every new EC2 credential would silently change
  behaviour for existing clients (for example, roles granted later would no
  longer show up in tokens). Keystone has no API microversions to tell old
  and new clients apart, so restrictions are opt-in per attribute.

Store restrictions in the encrypted blob
  No migration needed, but the restrictions could not be queried, and
  callers allowed to update the blob would be able to remove them.

Security Impact
---------------

* Restricted EC2 credentials reduce the impact of a leaked S3/EC2 key to the
  chosen roles, the chosen time window and, where enforced, the chosen API
  calls.

* Deleting an EC2 credential invalidates the tokens issued from it, which is
  not the case today. Tokens issued before the upgrade are not covered and
  remain valid until they expire.

* Existing credentials and clients that do not use the new attributes keep
  their current behaviour.

* Consumers that cache EC2 secrets together with the issued token (Ceph RGW)
  keep enforcing expiry and roles with their existing token checks, because
  the cached token is limited to the credential's roles and expires no later
  than the credential. Deleting a credential or removing a role from the
  user takes effect for such consumers once their cache entry expires, as it
  does for any cached token today. The same applies to services caching
  validated tokens in keystonemiddleware (``token_cache_time``).

* Access rules are only as good as the services enforcing them; see
  `Access rules`_. The ``1.1`` header version makes outdated
  keystonemiddleware fail closed instead of open.

* Rolling upgrades: keystone nodes that are not upgraded yet would ignore
  the new columns (issuing unrestricted tokens for restricted credentials)
  and cannot validate the new token payload. Both are avoided by the
  ``[credential] ec2_restrictions`` option, see `Other Deployer Impact`_.

* The secret part remains readable via GET and list. Hiding it is left to a
  separate proposal.

Notifications Impact
--------------------

None. Creating and deleting credentials already emits notifications;
authentication failures caused by expiry or missing roles go through the
existing ``authenticate`` failure notification.

Other End User Impact
---------------------

* python-openstackclient: ``openstack ec2 credentials create`` gains
  ``--name``, ``--description``, ``--expiration``, ``--role`` and
  ``--access-rules`` options mirroring ``openstack application credential
  create``; ``list`` and ``show`` display the new attributes.

* openstacksdk and gophercloud gain the new attributes.

* S3/EC2 clients (aws-cli, boto, rclone, ...) need no change.

Performance Impact
------------------

* Authenticating with a restricted credential adds a role assignment lookup
  and a few queries for roles and access rules. Unrestricted credentials are
  unaffected.

* Validating a token issued from an EC2 credential loads the credential
  (cached like other credential lookups) on every validation.

* The new Fernet payload is about 16 bytes larger than an application
  credential payload because of the 32 byte credential ID.

Other Deployer Impact
---------------------

* An expand-only database migration; no data migration.

* A new boolean option ``[credential] ec2_restrictions`` (default
  ``false``) controls the feature:

  - ``false``: EC2 tokens use the existing payloads and requests with the
    new attributes are rejected with ``400 Bad Request``. An upgraded node
    behaves exactly like one running the previous release, so mixed-version
    clusters keep working.

  - ``true``: all EC2 tokens use the new payload and restricted credentials
    can be created. Operators enable it once every keystone node runs the
    new release. As no restricted credential can exist before that, no old
    node ever sees one.

  A later release may change the default to ``true``. Turning the option off
  again makes tokens from restricted credentials fail validation and
  authentication with restricted credentials fail, rather than silently
  dropping their restrictions.

* keystonemiddleware must be upgraded on services that are expected to
  enforce access rules of EC2 credentials.


Developer Impact
----------------

Code that branches on token type (token model, providers, renderers) gains
one more case, ``ec2_credential_id``.

Implementation
==============

Assignee(s)
-----------

Primary assignee:
  kay-diam

Other contributors:
  None

Work Items
----------

* Database migration and SQL backend support for the new attributes.

* ``[credential] ec2_restrictions`` option gating the new attributes and
  the new token payload.

* API schema, validation and response changes for ``/v3/credentials`` and
  ``/v3/users/{user_id}/credentials/OS-EC2``.

* Expiry and role checks in ``/v3/ec2tokens`` and ``/v3/s3tokens``.

* Fernet ``EC2CredentialScopedPayload``, JWS claim, token model validation
  and the ``ec2_credential`` token section.

* Lifecycle: role deletion cleanup, access rule in-use checks.

* keystonemiddleware: enforce ``ec2_credential`` access rules, announce
  access rules version ``1.1``; keystone: require ``1.1`` for such tokens.

* python-openstackclient, openstacksdk support.

* api-ref, admin guide and release notes.

Dependencies
============

* keystonemiddleware change for access rule enforcement (keystone side can
  land first; tokens with access rules fail validation against old
  middleware).

Documentation Impact
====================

* api-ref for the credentials and OS-EC2 APIs, and the token response.

* Admin guide: EC2 credentials section, including the rolling upgrade
  constraint.

* Release note.

References
==========

* `Application credentials spec
  <https://specs.openstack.org/openstack/keystone-specs/specs/keystone/queens/application-credentials.html>`_

* `Application credential access rules spec
  <https://specs.openstack.org/openstack/keystone-specs/specs/keystone/train/capabilities-app-creds.html>`_

* `EC2 tokens API
  <https://docs.openstack.org/api-ref/identity/v3-ext/index.html#os-ec2-api>`_

-- Flowery /24 subnet-aware wrappers around zapret2 circular().
-- Seeds hrec.nstrategy from observation-learned /24 prefix tables on first packet
-- and shares verified working strategies live across subdomains in the same /24.
-- Purely generic IPv4 /24 prefix lookup; contains zero hardcoded site exceptions.

FLOWERY_SUBNET_SEEDS = FLOWERY_SUBNET_SEEDS or {}
FLOWERY_SUBNET_CONFIRMED = FLOWERY_SUBNET_CONFIRMED or {}
FLOWERY_UDP_SEEDS = FLOWERY_UDP_SEEDS or {}
FLOWERY_UDP_CONFIRMED = FLOWERY_UDP_CONFIRMED or {}
FLOWERY_DEFAULT_STRATEGY = FLOWERY_DEFAULT_STRATEGY or nil

local function flowery_subnet_key(desync)
	local ip = host_ip and host_ip(desync) or nil
	if not ip then
		return nil
	end
	local pfx = string.match(ip, "^(%d+%.%d+%.%d+)%.")
	if not pfx then
		return nil
	end
	return pfx .. ".0/24"
end

local function flowery_run_circular(ctx, desync, seeds_tbl, confirmed_tbl, tag)
	local subnet = nil
	local hrec = nil
	local prev_strategy = nil
	local ok_rec = false

	if desync and desync.track then
		subnet = flowery_subnet_key(desync)
		ok_rec, hrec = pcall(automate_host_record, desync)
		if ok_rec and hrec then
			prev_strategy = hrec.nstrategy
			if not hrec.nstrategy and subnet then
				local seed = confirmed_tbl[subnet] or seeds_tbl[subnet]
				if not seed and tag == "flowery_circular" and type(FLOWERY_DEFAULT_STRATEGY) == "number" and FLOWERY_DEFAULT_STRATEGY >= 1 then
					seed = FLOWERY_DEFAULT_STRATEGY
				end
				if type(seed) == "number" and seed >= 1 then
					hrec.nstrategy = seed
					prev_strategy = seed
					DLOG(tag .. ": seeded " .. subnet .. " -> strategy " .. seed)
				end
			end
		end
	end

	local verdict = circular(ctx, desync)

	if ok_rec and hrec and subnet and type(hrec.nstrategy) == "number" and hrec.nstrategy >= 1 then
		local ok_c, crec = pcall(automate_conn_record, desync)
		if ok_c and crec then
			if crec.nocheck and not crec.failure then
				confirmed_tbl[subnet] = hrec.nstrategy
				seeds_tbl[subnet] = hrec.nstrategy
			elseif prev_strategy and hrec.nstrategy ~= prev_strategy and not confirmed_tbl[subnet] then
				seeds_tbl[subnet] = hrec.nstrategy
				DLOG(tag .. ": live rotate " .. subnet .. " -> strategy " .. hrec.nstrategy)
			end
		end
	end

	return verdict
end

function flowery_circular(ctx, desync)
	return flowery_run_circular(ctx, desync, FLOWERY_SUBNET_SEEDS, FLOWERY_SUBNET_CONFIRMED, "flowery_circular")
end

function flowery_udp_circular(ctx, desync)
	return flowery_run_circular(ctx, desync, FLOWERY_UDP_SEEDS, FLOWERY_UDP_CONFIRMED, "flowery_udp_circular")
end
